// memlat.c: DRAM microbenchmarks for the engine cost model (scripts/engine/).
//
//   memlat chase SIZE_MIB THREADS CHAINS ITERS HUGE
//       Random pointer chase over a SIZE_MIB buffer of 64-byte nodes linked
//       in one random cycle (Sattolo). Each of THREADS threads walks CHAINS
//       independent cursors interleaved (memory-level parallelism inside one
//       core), ITERS steps per cursor. HUGE=1 madvise(MADV_HUGEPAGE), 0
//       MADV_NOHUGEPAGE. Prints ns per dependent load (per cursor) and the
//       aggregate random line loads/s.
//   memlat copy SIZE_MIB THREADS REPS
//       memcpy of SIZE_MIB per thread (own src/dst per thread) REPS times;
//       prints aggregate GB/s of bytes copied (each byte is read and written).
//   memlat freq SECONDS THREADS
//       Dependent integer add chain (1 cycle each): estimated core GHz per
//       thread while THREADS threads spin at once.
// Build: cc -O2 -march=native -pthread memlat.c -o memlat
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec * 1e-9;
}
static uint64_t rng = 88172645463325252ull;
static uint64_t xr(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng; }

typedef struct { uint64_t next; uint64_t pad[7]; } node_t;
static node_t *nodes;
static uint64_t nn;
static int chains;
static long iters;
static volatile int go;
typedef struct { int id; double secs; uint64_t sink; } targ_t;

static void *chase_thread(void *p) {
    targ_t *a = p;
    uint64_t cur[64];
    for (int c = 0; c < chains; c++) cur[c] = ((uint64_t)a->id * 7919 + (uint64_t)c * 104729) * 2654435761ull % nn;
    while (!go) ;
    double t0 = now();
    for (long i = 0; i < iters; i++)
        for (int c = 0; c < chains; c++) cur[c] = nodes[cur[c]].next;
    a->secs = now() - t0;
    uint64_t s = 0;
    for (int c = 0; c < chains; c++) s += cur[c];
    a->sink = s;
    return 0;
}

static size_t csz;
static void *copy_thread(void *p) {
    targ_t *a = p;
    char *src = mmap(0, csz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    char *dst = mmap(0, csz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memset(src, 1, csz); memset(dst, 2, csz);
    __sync_fetch_and_add(&go, 1);
    while (go < 1000) ;
    double t0 = now();
    for (long r = 0; r < iters; r++) { memcpy(dst, src, csz); src[r % csz]++; }
    a->secs = now() - t0;
    a->sink = dst[12345];
    return 0;
}

static double fsecs;
static void *freq_thread(void *p) {
    targ_t *a = p;
    while (!go) ;
    uint64_t x = a->id, n = 0;
    double t0 = now(), t;
    do {
        for (int i = 0; i < 1000000; i++)
            __asm__ volatile("add $1, %0\n\tadd $1, %0\n\tadd $1, %0\n\tadd $1, %0\n\t"
                             "add $1, %0\n\tadd $1, %0\n\tadd $1, %0\n\tadd $1, %0" : "+r"(x));
        n += 8000000;
        t = now();
    } while (t - t0 < fsecs);
    a->secs = (t - t0) / n;
    a->sink = x;
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: see header\n"); return 2; }
    pthread_t t[256]; targ_t a[256];
    if (!strcmp(argv[1], "chase")) {
        size_t mib = atol(argv[2]); int th = atoi(argv[3]); chains = atoi(argv[4]); iters = atol(argv[5]); int huge = atoi(argv[6]);
        size_t bytes = mib << 20; nn = bytes / sizeof(node_t);
        nodes = mmap(0, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        madvise(nodes, bytes, huge ? MADV_HUGEPAGE : MADV_NOHUGEPAGE);
        uint32_t *perm = malloc(nn * sizeof(uint32_t));
        for (uint64_t i = 0; i < nn; i++) perm[i] = i;
        for (uint64_t i = nn - 1; i > 0; i--) { uint64_t j = xr() % i; uint32_t x = perm[i]; perm[i] = perm[j]; perm[j] = x; }
        for (uint64_t i = 0; i < nn; i++) nodes[perm[i]].next = perm[(i + 1) % nn];
        free(perm);
        for (int i = 0; i < th; i++) { a[i].id = i; pthread_create(&t[i], 0, chase_thread, &a[i]); }
        go = 1;
        double maxs = 0, sum = 0;
        for (int i = 0; i < th; i++) { pthread_join(t[i], 0); if (a[i].secs > maxs) maxs = a[i].secs; sum += a[i].secs; }
        double per = sum / th / iters * 1e9;
        double total = (double)th * chains * iters / maxs;
        printf("chase size_mib=%zu threads=%d chains=%d huge=%d ns_per_dep_load=%.1f loads_per_s_total=%.0f loads_per_s_per_thread=%.0f\n",
               mib, th, chains, huge, per, total, total / th);
    } else if (!strcmp(argv[1], "copy")) {
        csz = (size_t)atol(argv[2]) << 20; int th = atoi(argv[3]); iters = atol(argv[4]);
        for (int i = 0; i < th; i++) { a[i].id = i; pthread_create(&t[i], 0, copy_thread, &a[i]); }
        while (go < th) ;
        go = 1000;
        double maxs = 0;
        for (int i = 0; i < th; i++) { pthread_join(t[i], 0); if (a[i].secs > maxs) maxs = a[i].secs; }
        printf("copy size_mib=%zu threads=%d GB_per_s_total=%.2f GB_per_s_per_thread=%.2f\n", csz >> 20, th,
               (double)csz * iters * th / maxs / 1e9, (double)csz * iters / maxs / 1e9);
    } else if (!strcmp(argv[1], "freq")) {
        fsecs = atof(argv[2]); int th = atoi(argv[3]);
        for (int i = 0; i < th; i++) { a[i].id = i; pthread_create(&t[i], 0, freq_thread, &a[i]); }
        go = 1;
        double sum = 0, mn = 1e9, mx = 0;
        for (int i = 0; i < th; i++) { pthread_join(t[i], 0); double g = 1e-9 / a[i].secs; sum += g; if (g < mn) mn = g; if (g > mx) mx = g; }
        printf("freq threads=%d ghz_mean=%.3f ghz_min=%.3f ghz_max=%.3f\n", th, sum / th, mn, mx);
    }
    return 0;
}
