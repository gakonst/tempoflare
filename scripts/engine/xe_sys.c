// xe_sys.c: the C floor of the X-M0 systems microbenchmarks (the same
// algorithms, data and arguments as src-tl/xe/drivers/xe_sysbench.tl, whose
// header describes each bench). Lines read lang=c.
//
//   gcc -O2 -march=native -o xe_sys_c scripts/engine/xe_sys.c
//   xe_sys_c probe ACCTS PAGES CELL QUERIES SEED
//   xe_sys_c bal   ACCTS PAGES W TRANSFERS HOT SEED
//   xe_sys_c ring  A_CPU B_CPU B RECORDS PINGPONG PAUSE CAP
//   xe_sys_c bar   P ROUNDS SPIN FUTEX CPU0 CPU1 ...
//   xe_sys_c fault MB
//   xe_sys_c qring|qarena|qbar|qwake|qloop|qaloop ...  xe_ring.tl's protocols (see
//       src-tl/xe/drivers/xe_ringbench.tl for the arguments)
//
// Differences from tl0, on purpose: no bounds checks, spin waits use
// _mm_pause when PAUSE is 1 (inline, not a call), prefetches are
// __builtin_prefetch.
#define _GNU_SOURCE
#include <errno.h>
#include <immintrin.h>
#include <x86intrin.h>
#include <linux/futex.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

typedef uint64_t u64;

#ifndef MAP_HUGE_2MB
#define MAP_HUGE_2MB (21 << 26)
#endif
#ifndef MADV_POPULATE_WRITE
#define MADV_POPULATE_WRITE 23
#endif

enum { GOT_PLAIN, GOT_HUGETLB, GOT_THP, GOT_4K };
static int got;

static u64 now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (u64)t.tv_sec * 1000000000ull + t.tv_nsec;
}

static u64 cpu_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t);
    return (u64)t.tv_sec * 1000000000ull + t.tv_nsec;
}

static u64 mix(u64 x) {
    u64 z = x + 11400714819323198485ull;
    z = (z ^ (z >> 30)) ^ ((z << 17) | (z >> 47));
    z = z ^ (z >> 27) ^ ((z << 41) | (z >> 23));
    z = z ^ (z >> 31) ^ ((z << 7) | (z >> 57));
    return z;
}

static int populate(void *p, u64 n) {
    if (madvise(p, n, MADV_POPULATE_WRITE) == 0) return 1;
    for (u64 i = 0; i < n; i += 4096) ((volatile char *)p)[i] = ((volatile char *)p)[i];
    return 0;
}

static u64 r2m(u64 n) { return (n + 2097151) / 2097152 * 2097152; }

// PAGES as xe_sysbench: 0 private 4k, 1 private THP, 2 shared hugetlb (falls back), 3 shared plain;
// 16 adds prefault, 32 forces shared.
static void *map(u64 n, int pg) {
    int share = (pg == 0 || pg == 1) ? MAP_PRIVATE : MAP_SHARED;
    void *p = MAP_FAILED;
    got = GOT_PLAIN;
    if (pg == 2) {
        p = mmap(0, r2m(n), PROT_READ | PROT_WRITE, share | MAP_ANONYMOUS | MAP_HUGETLB | MAP_HUGE_2MB, -1, 0);
        if (p != MAP_FAILED) got = GOT_HUGETLB;
    }
    if (p == MAP_FAILED) {
        p = mmap(0, n, PROT_READ | PROT_WRITE, share | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        if (p == MAP_FAILED) { perror("mmap"); exit(88); }
        if (pg == 1 || pg == 2) { if (madvise(p, n, MADV_HUGEPAGE) == 0) got = GOT_THP; }
        else if (pg == 0) { if (madvise(p, n, MADV_NOHUGEPAGE) == 0) got = GOT_4K; }
    }
    return p;
}

static void unmap(void *p, u64 n, int g) { munmap(p, g == GOT_HUGETLB ? r2m(n) : n); }

static void pin(int cpu) {
    cpu_set_t s;
    CPU_ZERO(&s);
    CPU_SET(cpu, &s);
    sched_setaffinity(0, sizeof s, &s);
}

static u64 hugekb(void) {
    FILE *f = fopen("/proc/self/smaps_rollup", "r");
    char line[256];
    u64 tot = 0;
    if (!f) return 0;
    while (fgets(line, sizeof line, f))
        if (strstr(line, "Huge") || strstr(line, "Pmd")) {
            char *c = strchr(line, ':');
            if (c) tot += strtoull(c + 1, 0, 10);
        }
    fclose(f);
    return tot;
}

static const char *pname(int pg) { return pg == 0 ? "4k" : pg == 1 ? "thp" : pg == 2 ? "hugetlb" : "shm"; }
static const char *gname(int g) { return g == GOT_HUGETLB ? "hugetlb" : g == GOT_THP ? "thp" : g == GOT_4K ? "4k" : "plain"; }
static void size(char *b, u64 n) {
    if (n >= 1048576 && n % 1048576 == 0) sprintf(b, "%lluM", (unsigned long long)(n / 1048576));
    else if (n >= 1024 && n % 1024 == 0) sprintf(b, "%lluK", (unsigned long long)(n / 1024));
    else sprintf(b, "%llu", (unsigned long long)n);
}
static void mname(char *b, int m) {
    if (m == 0) strcpy(b, "dep");
    else if (m == 1) strcpy(b, "seq");
    else sprintf(b, "pf%d", m);
}
// two decimals, rounded down, as xe_sysbench prints
static double fx(u64 num, u64 den) { return den ? (double)(num * 100 / den) / 100.0 : 0; }

static u64 arg(int argc, char **argv, int i, u64 def) { return argc > i ? strtoull(argv[i], 0, 10) : def; }

// x, with a value gcc cannot see through: the dep modes' "adds 0" stays a
// data dependency instead of being folded away.
static inline u64 opaque(u64 x) {
    __asm__("" : "+r"(x));
    return x;
}

// ---- probe ----

static u64 find32(const u64 *t, u64 mask, u64 w0, u64 w1, u64 w2) {
    u64 c = w1 & mask;
    for (u64 it = 0; it <= mask; it++) {
        const u64 *e = t + c * 4;
        u64 hi = e[2];
        if ((hi >> 32) == 0) return 0;
        if (e[0] == w0 && e[1] == w1 && (hi & 0xFFFFFFFF) == w2) return hi >> 32;
        c = (c + 1) & mask;
    }
    return 0;
}

static u64 find16(const u64 *t, u64 mask, const u64 *a, u64 w0, u64 w1, u64 w2) {
    u64 c = w1 & mask;
    for (u64 it = 0; it <= mask; it++) {
        u64 v = t[c * 2 + 1];
        if (v == 0) return 0;
        if (t[c * 2] == w0) {
            const u64 *ad = a + (v - 1) * 4;
            if (ad[1] == w1 && (ad[2] & 0xFFFFFFFF) == w2) return v;
        }
        c = (c + 1) & mask;
    }
    return 0;
}

// Each pass loop is specialized per mode (a constant after inlining): with
// mode a runtime value gcc turns "if (mode == 0) dep = r >> 40" into a cmov,
// which makes every mode dependent.
static inline __attribute__((always_inline)) u64 prun_m(const u64 *t, u64 mask, const u64 *a, int cell, const u64 *q, u64 nq, const int mode) {
    u64 err = 0, dep = 0;
    for (u64 i = 0; i < nq; i++) {
        if (mode >= 8 && i + mode < nq) {
            u64 h = q[(i + mode) * 4 + 1] & mask;
            __builtin_prefetch((const char *)t + h * cell);
        }
        const u64 *k = q + i * 4 + dep;
        u64 r = cell == 32 ? find32(t, mask, k[0], k[1], k[2]) : find16(t, mask, a, k[0], k[1], k[2]);
        if (r != k[3] + 1) err++;
        if (mode == 0) dep = opaque(r) >> 40;
    }
    return err;
}

static u64 prun(const u64 *t, u64 mask, const u64 *a, int cell, const u64 *q, u64 nq, int mode) {
    switch (mode) {
    case 0: return cell == 32 ? prun_m(t, mask, a, 32, q, nq, 0) : prun_m(t, mask, a, 16, q, nq, 0);
    case 1: return cell == 32 ? prun_m(t, mask, a, 32, q, nq, 1) : prun_m(t, mask, a, 16, q, nq, 1);
    case 8: return cell == 32 ? prun_m(t, mask, a, 32, q, nq, 8) : prun_m(t, mask, a, 16, q, nq, 8);
    default: return cell == 32 ? prun_m(t, mask, a, 32, q, nq, 16) : prun_m(t, mask, a, 16, q, nq, 16);
    }
}

static int probe(int argc, char **argv) {
    u64 na = arg(argc, argv, 2, 1048576), pg = arg(argc, argv, 3, 2), cell = arg(argc, argv, 4, 32);
    u64 nq = arg(argc, argv, 5, 2097152), seed = arg(argc, argv, 6, 1);
    if (na < 16 || (na & (na - 1)) || na > 268435456 || (cell != 16 && cell != 32)) return 88;
    u64 nc = 2 * na, mask = nc - 1;
    u64 *t = map(nc * cell, pg);
    int g = got;
    u64 *a = map(na * 32, pg);
    u64 s0 = mix(seed);
    for (u64 i = 0; i < na; i++) {
        u64 w0 = mix(i ^ s0), w1 = mix(w0), w2 = mix(w1) & 0xFFFFFFFF;
        a[i * 4] = w0; a[i * 4 + 1] = w1; a[i * 4 + 2] = w2;
        u64 c = w1 & mask;
        if (cell == 32) {
            while (t[c * 4 + 2] >> 32) c = (c + 1) & mask;
            t[c * 4] = w0; t[c * 4 + 1] = w1; t[c * 4 + 2] = w2 | ((i + 1) << 32);
        } else {
            while (t[c * 2 + 1]) c = (c + 1) & mask;
            t[c * 2] = w0; t[c * 2 + 1] = i + 1;
        }
    }
    u64 *q = map(nq * 32, 3 /* plain */);
    munmap(q, nq * 32);
    q = mmap(0, nq * 32, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    u64 qs = mix(seed ^ 77);
    for (u64 i = 0; i < nq; i++) {
        u64 j = mix(qs ^ i) % na;
        memcpy(q + i * 4, a + j * 4, 24);
        q[i * 4 + 3] = j;
    }
    u64 hkb = hugekb();
    int modes[4] = {0, 1, 8, 16};
    char sb[32], mb[16];
    size(sb, na);
    for (int m = 0; m < 4; m++) {
        u64 t0 = now_ns();
        u64 err = prun(t, mask, a, cell, q, nq, modes[m]);
        u64 t1 = now_ns();
        mname(mb, modes[m]);
        printf("xe_sys bench=probe size=%s pages=%s got=%s cell=%llu mode=%s lang=c ns=%.2f huge_mb=%llu err=%llu\n", sb, pname(pg), gname(g),
               (unsigned long long)cell, mb, fx(t1 - t0, nq), (unsigned long long)(hkb / 1024), (unsigned long long)err);
        fflush(stdout);
    }
    return 0;
}

// ---- bal ----

static u64 bfail;

static inline __attribute__((always_inline)) u64 brun8_m(u64 *tk, u64 *fe, const u64 *x, u64 nt, const int mode) {
    u64 coll = 0, fail = 0, dep = 0;
    for (u64 i = 0; i < nt; i++) {
        if (mode >= 8 && i + mode < nt) {
            u64 y = x[(i + mode) * 2];
            __builtin_prefetch(fe + (y & 0xFFFFFFFF));
            __builtin_prefetch(tk + (y & 0xFFFFFFFF));
            __builtin_prefetch(tk + (y >> 32));
        }
        u64 y = x[i * 2 + dep], amt = x[i * 2 + 1 + dep];
        u64 s = y & 0xFFFFFFFF, r = y >> 32, fee = 3 + (amt & 7);
        u64 fb = fe[s], sb = tk[s], rb = tk[r];
        if (fb >= fee && sb >= amt) {
            fe[s] = fb - fee;
            tk[s] = sb - amt;
            tk[r] += amt;
            coll += fee;
        } else fail++;
        if (mode == 0) dep = opaque(fb | sb | rb) >> 63;
    }
    bfail = fail;
    return coll;
}

static inline __attribute__((always_inline)) u64 brun128_m(u64 *tk, u64 *fe, const u64 w, const u64 *x, u64 nt, const int mode) {
    u64 coll = 0, fail = 0, dep = 0, ww = w / 8;
    for (u64 i = 0; i < nt; i++) {
        if (mode >= 8 && i + mode < nt) {
            u64 y = x[(i + mode) * 2];
            __builtin_prefetch(fe + (y & 0xFFFFFFFF) * ww);
            __builtin_prefetch(tk + (y & 0xFFFFFFFF) * ww);
            __builtin_prefetch(tk + (y >> 32) * ww);
        }
        u64 y = x[i * 2 + dep], amt = x[i * 2 + 1 + dep];
        u64 *f = fe + (y & 0xFFFFFFFF) * ww, *s = tk + (y & 0xFFFFFFFF) * ww, *r = tk + (y >> 32) * ww;
        u64 fee = 3 + (amt & 7), hi = f[1] | s[1] | r[1];
        unsigned __int128 fb = (unsigned __int128)f[1] << 64 | f[0], sb = (unsigned __int128)s[1] << 64 | s[0];
        if (fb >= fee && sb >= amt) {
            fb -= fee;
            f[0] = (u64)fb; f[1] = (u64)(fb >> 64);
            sb -= amt;
            s[0] = (u64)sb; s[1] = (u64)(sb >> 64);
            unsigned __int128 rb = ((unsigned __int128)r[1] << 64 | r[0]) + amt;
            r[0] = (u64)rb; r[1] = (u64)(rb >> 64);
            coll += fee;
        } else fail++;
        if (mode == 0) dep = opaque(hi) >> 63;
    }
    bfail = fail;
    return coll;
}

static u64 brun8(u64 *tk, u64 *fe, const u64 *x, u64 nt, int mode) {
    switch (mode) {
    case 0: return brun8_m(tk, fe, x, nt, 0);
    case 1: return brun8_m(tk, fe, x, nt, 1);
    case 8: return brun8_m(tk, fe, x, nt, 8);
    default: return brun8_m(tk, fe, x, nt, 16);
    }
}

static u64 brun128w(u64 *tk, u64 *fe, const u64 w, const u64 *x, u64 nt, int mode) {
    switch (mode) {
    case 0: return brun128_m(tk, fe, w, x, nt, 0);
    case 1: return brun128_m(tk, fe, w, x, nt, 1);
    case 8: return brun128_m(tk, fe, w, x, nt, 8);
    default: return brun128_m(tk, fe, w, x, nt, 16);
    }
}

static u64 brun128(u64 *tk, u64 *fe, u64 w, const u64 *x, u64 nt, int mode) {
    return w == 16 ? brun128w(tk, fe, 16, x, nt, mode) : brun128w(tk, fe, 32, x, nt, mode);
}

static u64 bsum(const u64 *c, u64 na, u64 w) {
    u64 s = 0;
    for (u64 i = 0; i < na; i++) s += c[i * (w / 8)];
    return s;
}

static int bal(int argc, char **argv) {
    u64 na = arg(argc, argv, 2, 1048576), pg = arg(argc, argv, 3, 2), w = arg(argc, argv, 4, 16);
    u64 nt = arg(argc, argv, 5, 2097152), hot = arg(argc, argv, 6, 0), seed = arg(argc, argv, 7, 1);
    if (na < 16 || hot > na || na > 268435456 || (w != 8 && w != 16 && w != 32)) return 88;
    u64 cb = na * w;
    u64 *tk = map(cb, pg);
    int g = got;
    u64 *fe = map(cb, pg);
    u64 init = 17179869184ull;
    for (u64 i = 0; i < na; i++) { tk[i * (w / 8)] = init; fe[i * (w / 8)] = init; }
    u64 *hs = malloc(hot * 8 + 8);
    for (u64 i = 0; i < hot; i++) hs[i] = mix(seed ^ 0x5eed ^ (i << 20)) % na;
    u64 *x = mmap(0, nt * 16, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    u64 ts = mix(seed ^ 99);
    for (u64 i = 0; i < nt; i++) {
        u64 r1 = mix(ts ^ (i * 2)), r2 = mix(r1);
        u64 s = r1 % na, r = r2 % na;
        if (hot) { s = hs[r1 % hot]; r = hs[r2 % hot]; }
        x[i * 2] = s | (r << 32);
        x[i * 2 + 1] = 1 + (r2 >> 54);
    }
    u64 hkb = hugekb(), coll = 0, fails = 0;
    int modes[4] = {0, 1, 8, 16};
    char sb[32], mb[16];
    size(sb, na);
    for (int m = 0; m < 4; m++) {
        u64 t0 = now_ns();
        u64 c = w == 8 ? brun8(tk, fe, x, nt, modes[m]) : brun128(tk, fe, w, x, nt, modes[m]);
        u64 t1 = now_ns();
        coll += c;
        fails += bfail;
        u64 err = fails;
        if (bsum(tk, na, w) != na * init || bsum(fe, na, w) + coll != na * init) err += 1000000;
        mname(mb, modes[m]);
        printf("xe_sys bench=bal size=%s pages=%s got=%s w=%llu hot=%llu mode=%s lang=c ns=%.2f huge_mb=%llu err=%llu\n", sb, pname(pg), gname(g),
               (unsigned long long)w, (unsigned long long)hot, mb, fx(t1 - t0, nt), (unsigned long long)(hkb / 1024), (unsigned long long)err);
        fflush(stdout);
    }
    return 0;
}

// ---- shared-word waits ----

static inline u64 ld(volatile u64 *p) { return *p; }
static inline void st(volatile u64 *p, u64 v) { *p = v; }

static u64 until(volatile u64 *w, u64 v, int pause) {
    u64 x;
    while ((x = ld(w)) < v)
        if (pause) _mm_pause();
    return x;
}

// ---- ring ----
// layout as xe_sysbench: tail at 0, head at 128, ready at 256, bad at 384, done at 392, records from 4096

static int ring(int argc, char **argv) {
    int acpu = arg(argc, argv, 2, 0), bcpu = arg(argc, argv, 3, 1);
    u64 b = arg(argc, argv, 4, 64), total = arg(argc, argv, 5, 4194304), pp = arg(argc, argv, 6, 0);
    int pause = arg(argc, argv, 7, 0);
    u64 cap = arg(argc, argv, 8, 4096);
    if (b < 1 || cap < 1 || (cap & (cap - 1)) || b > cap) return 88;
    total = total / b * b;
    u64 shb = 4096 + cap * 64;
    char *sh = mmap(0, shb, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    populate(sh, shb);
    volatile u64 *tailw = (u64 *)sh, *headw = (u64 *)(sh + 128), *ready = (u64 *)(sh + 256);
    volatile u64 *recs = (u64 *)(sh + 4096);
    pid_t pid = fork();
    if (pid == 0) {
        pin(bcpu);
        st(ready, 1);
        u64 head = 0, tc = 0, bad = 0, sum = 0;
        while (head < total) {
            if (head == tc) {
                st(headw, head);
                tc = until(tailw, head + 1, pause);
            }
            volatile u64 *r = recs + (head & (cap - 1)) * 8;
            u64 w0 = r[0];
            sum += r[1] + r[2] + r[3] + r[4] + r[5] + r[6];
            u64 w7 = r[7];
            if (w0 != head || w7 != head + 7) bad++;
            head++;
        }
        st(headw, head);
        st((u64 *)(sh + 384), bad + (sum & 0));
        st((u64 *)(sh + 392), 1);
        _exit(0);
    }
    pin(acpu);
    until(ready, 1, 0);
    u64 t0 = now_ns(), tail = 0, hc = 0;
    for (u64 k = 0; k < total / b; k++) {
        tail = k * b;
        if (tail + b > cap && hc < tail + b - cap) hc = until(headw, tail + b - cap, pause);
        for (u64 j = 0; j < b; j++) {
            u64 s = tail + j;
            volatile u64 *r = recs + (s & (cap - 1)) * 8;
            r[0] = s; r[1] = s + 1; r[2] = s + 2; r[3] = s + 3; r[4] = s + 4; r[5] = s + 5; r[6] = s + 6; r[7] = s + 7;
        }
        tail += b;
        st(tailw, tail);
        if (pp) hc = until(headw, tail, pause);
    }
    until(headw, total, pause);
    u64 t1 = now_ns();
    waitpid(pid, 0, 0);
    u64 err = *(u64 *)(sh + 384) + (*(u64 *)(sh + 392) != 1) * 1000000;
    u64 ns = t1 - t0;
    printf("xe_sys bench=ring a_cpu=%d b_cpu=%d b=%llu pp=%llu wait=%s lang=c ns=%.2f ns_rec=%.2f mrec_s=%.2f err=%llu\n", acpu, bcpu,
           (unsigned long long)b, (unsigned long long)pp, pause ? "pause" : "spin", fx(ns, total / b), fx(ns, total),
           ns ? (double)(total * 100000 / ns) / 100.0 : 0, (unsigned long long)err);
    return 0;
}

// ---- bar ----

#define MAXP 16

static long futex(volatile u64 *a, int op, u64 v, const struct timespec *ts) {
    return syscall(SYS_futex, (void *)a, op, (unsigned)v, ts, 0, 0);
}

static u64 bwait(char *sh, int p, int i, u64 g, u64 spin, int fx_) {
    u64 sl = 0;
    struct timespec ts = {0, 1000000};
    for (int j = 0; j < p; j++) {
        if (j == i) continue;
        volatile u64 *gj = (u64 *)(sh + 128 * j);
        u64 k = 0, x, t0 = 0;
        int over = 0;
        while ((x = ld(gj)) < g) {
            k++;
            if (fx_ && !over && (k & 15) == 0) {
                _mm_lfence();
                u64 t = __rdtsc();
                if (!t0) t0 = t;
                else if (t - t0 > spin) over = 1;
            }
            if (over) {
                st((u64 *)(sh + 128 * i + 8), g * 64 + j);
                _mm_mfence();
                x = ld(gj);
                if (x < g) { futex(gj, FUTEX_WAIT, x, &ts); sl++; }
                st((u64 *)(sh + 128 * i + 8), 0);
            }
        }
    }
    return sl;
}

static u64 brounds(char *sh, int p, int i, u64 rounds, u64 spin, int fx_) {
    u64 sl = 0;
    for (u64 g = 1; g <= rounds; g++) {
        st((u64 *)(sh + 128 * i), g);
        if (fx_) {
            _mm_mfence();
            for (int j = 0; j < p; j++)
                if (j != i && ld((u64 *)(sh + 128 * j + 8)) == g * 64 + i) futex((u64 *)(sh + 128 * i), FUTEX_WAKE, 64, 0);
        }
        sl += bwait(sh, p, i, g, spin, fx_);
    }
    return sl;
}

static int bar(int argc, char **argv) {
    int p = arg(argc, argv, 2, 2);
    u64 rounds = arg(argc, argv, 3, 1000000), spin = arg(argc, argv, 4, 1000);
    int fx_ = arg(argc, argv, 5, 0);
    int cpus[MAXP];
    if (p < 2 || p > MAXP) return 88;
    for (int i = 0; i < p; i++) cpus[i] = arg(argc, argv, 6 + i, i);
    u64 shb = 128 * MAXP + 128;
    char *sh = mmap(0, shb, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    populate(sh, shb);
    int me = 0;
    for (int i = 1; i < p; i++) {
        if (fork() == 0) { me = i; break; }
    }
    pin(cpus[me]);
    st((u64 *)(sh + 128 * me + 16), 1);
    if (me) {
        until((u64 *)(sh + 128 * MAXP), 1, 0);
        brounds(sh, p, me, rounds, spin, fx_);
        _exit(0);
    }
    for (int i = 1; i < p; i++) until((u64 *)(sh + 128 * i + 16), 1, 0);
    st((u64 *)(sh + 128 * MAXP), 1);
    u64 c0 = cpu_ns(), t0 = now_ns();
    u64 sl = brounds(sh, p, 0, rounds, spin, fx_);
    u64 t1 = now_ns(), c1 = cpu_ns();
    for (int i = 1; i < p; i++) wait(0);
    printf("xe_sys bench=bar p=%d cpus=", p);
    for (int i = 0; i < p; i++) printf(i ? ",%d" : "%d", cpus[i]);
    if (fx_) printf(" wait=futex%llu", (unsigned long long)spin);
    else printf(" wait=spin");
    printf(" lang=c ns=%.2f cpu_ns=%.2f sleeps_k=%.2f err=0\n", fx(t1 - t0, rounds), fx(c1 - c0, rounds), fx(sl * 1000, rounds));
    return 0;
}

// ---- fault ----

static void touch(char *p, u64 n) {
    for (u64 i = 0; i + 8 <= n; i += 4096) *(volatile u64 *)(p + i) = i;
}

static void fline(const char *k, u64 ns, u64 pages, int nopop) {
    printf("xe_sys bench=fault kind=%s lang=c ns=%.2f%s\n", k, fx(ns, pages), nopop ? " pop=fallback" : "");
    fflush(stdout);
}

static int fault(int argc, char **argv) {
    u64 mb = arg(argc, argv, 2, 256);
    if (mb < 2) return 88;
    u64 n = mb << 20, pages = n / 4096, t0, t1, t2;
    char *a = map(n, 3);
    t0 = now_ns(); touch(a, n); t1 = now_ns(); touch(a, n); t2 = now_ns();
    fline("touch", t1 - t0, pages, 0);
    fline("retouch", t2 - t1, pages, 0);
    unmap(a, n, got);
    char *b = map(n, 3);
    t0 = now_ns(); int ok = populate(b, n); t1 = now_ns(); touch(b, n); t2 = now_ns();
    fline("populate", t1 - t0, pages, !ok);
    fline("pop_touch", t2 - t1, pages, 0);
    unmap(b, n, got);
    char *c = map(n, 0);
    t0 = now_ns(); touch(c, n); t1 = now_ns();
    fline("priv_touch", t1 - t0, pages, 0);
    unmap(c, n, got);
    char *d = map(n, 2);
    if (got == GOT_HUGETLB) { t0 = now_ns(); populate(d, n); t1 = now_ns(); fline("huge_pop", t1 - t0, pages, 0); }
    unmap(d, n, got);
    char *e = map(n, 2);
    if (got == GOT_HUGETLB) { t0 = now_ns(); touch(e, n); t1 = now_ns(); fline("huge_touch", t1 - t0, pages, 0); }
    unmap(e, n, got);
    return 0;
}

// ---- the xe_ring.tl protocols (src-tl/xe/xe_ring.tl; benches as
// src-tl/xe/drivers/xe_ringbench.tl) ----
//
// Same layout and steps as xe_ring.tl: head @0 (producer), tail @64
// (consumer), consumer sleep flag @128 (sleeps @136, timeouts @144),
// producer sleep flag @192 (@200, @208), entries from 4096; each end keeps
// a private copy of its own index and a cached copy of the other's, reads
// the shared line only when its cache says full or empty, stores its index
// once per batch, then (after an mfence unless the ring skips it) reads the
// other side's sleep flag and futex-wakes it. Waits pause-poll, then set
// the flag, fence, re-read and futex-wait with a backstop.

typedef uint32_t u32;
#define QX_HDR 4096
static u64 q_backstop = 200000;

// NT rings (XQ_O_NT): the producer writes the payload with movnti and the
// next publish does sfence before its head store.
static int q_ntpend;

typedef struct {
    char *b;
    u64 mask, esz, fence;
    u64 ph, pct, ct, cch;
} qring_t;

#define QW(r, off) ((volatile u64 *)((r)->b + (off)))

static void q_make(qring_t *r, u64 cap, u64 esz, int fence) {
    u64 n = QX_HDR + cap * esz;
    int pg = n >= 2097152 ? 2 : 3;
    r->b = map(n, pg);
    populate(r->b, n);
    r->mask = cap - 1;
    r->esz = esz;
    r->fence = fence;
    r->ph = r->pct = r->ct = r->cch = 0;
}

static inline void q_kick(qring_t *r, u64 off, u64 fl, u64 cnt) {
    if (r->fence) _mm_mfence();
    if (*QW(r, fl)) {
        syscall(SYS_futex, QW(r, off), FUTEX_WAKE, 0x7fffffff, 0, 0, 0);
        *QW(r, cnt) += 1;
    }
}

static void q_sleep(qring_t *r, u64 off, u64 seen, u64 fl, u64 flv, u64 wc, u64 tc) {
    *QW(r, fl) = flv;
    _mm_mfence();
    if ((u32)*QW(r, off) == (u32)seen) {
        *QW(r, wc) += 1;
        struct timespec ts = {q_backstop / 1000000000, q_backstop % 1000000000};
        long e = syscall(SYS_futex, QW(r, off), FUTEX_WAIT, (u32)seen, &ts, 0, 0);
        if (e != 0 && errno == ETIMEDOUT) *QW(r, tc) += 1;
    }
    *QW(r, fl) = 0;
}

static inline u64 q_free(qring_t *r, u64 want) {
    u64 cap = r->mask + 1;
    if (cap - (r->ph - r->pct) < want) r->pct = *QW(r, 64);
    u64 f = cap - (r->ph - r->pct);
    return f > want ? want : f;
}
static inline u64 q_reserve(qring_t *r, u64 want) { return q_free(r, want); }
static inline char *q_slot(qring_t *r, u64 i) { return r->b + QX_HDR + (((r->ph + i) & r->mask) * r->esz); }
static inline void q_pub(qring_t *r, u64 k) {
    if (q_ntpend) { _mm_sfence(); q_ntpend = 0; }
    r->ph += k;
    *QW(r, 0) = r->ph;
    q_kick(r, 0, 128, 320);
}
static u64 q_wait_room(qring_t *r, u64 want, u64 polls) {
    u64 cap = r->mask + 1;
    if (want > cap) want = cap;
    u64 f = q_free(r, want);
    for (u64 i = 0; f < want && i < polls; i++) { _mm_pause(); f = q_free(r, want); }
    if (f >= want) return f;
    q_sleep(r, 64, r->pct, 192, 1, 200, 208);
    return q_free(r, want);
}
static inline u64 q_have(qring_t *r) {
    u64 a = r->cch - r->ct;
    if (a == 0) { r->cch = *QW(r, 0); a = r->cch - r->ct; }
    return a;
}
static inline u64 q_peek(qring_t *r, u64 max) { u64 a = q_have(r); return a > max ? max : a; }
static inline char *q_at(qring_t *r, u64 i) { return r->b + QX_HDR + (((r->ct + i) & r->mask) * r->esz); }
static inline void q_rel(qring_t *r, u64 k) {
    r->ct += k;
    *QW(r, 64) = r->ct;
    q_kick(r, 64, 192, 384);
}
static u64 q_wait(qring_t *r, u64 polls) {
    u64 a = q_have(r);
    for (u64 i = 0; a == 0 && i < polls; i++) { _mm_pause(); a = q_have(r); }
    if (a) return a;
    q_sleep(r, 0, r->ct, 128, 1, 136, 144);
    return q_have(r);
}

static void q_wr(char *e, u64 esz, u64 s) {
    if (esz < 8) { *(volatile uint32_t *)e = (uint32_t)s; return; }
    for (u64 j = 0; j + 8 <= esz; j += 8) *(volatile u64 *)(e + j) = s + j;
}
static void q_wr_nt(char *e, u64 esz, u64 s) {
    if (esz < 8) { _mm_stream_si32((int *)e, (int)s); q_ntpend = 1; return; }
    for (u64 j = 0; j + 8 <= esz; j += 8) _mm_stream_si64((long long *)(e + j), (long long)(s + j));
    q_ntpend = 1;
}
static u64 q_first;
static u64 q_rd(const char *e, u64 esz) {
    if (esz < 8) { u64 v = *(volatile uint32_t *)e; q_first = v; return v; }
    u64 s = 0;
    q_first = *(volatile u64 *)e;
    for (u64 j = 0; j + 8 <= esz; j += 8) s += *(volatile u64 *)(e + j);
    return s;
}
static void spin_until(volatile u64 *w, u64 v) { while (*w < v) _mm_pause(); }

static void q_echo_wait(qring_t *qb, u64 polls) {
    for (;;) if (q_wait(qb, polls) && q_peek(qb, 1)) { q_rel(qb, 1); return; }
}
static void q_echo(qring_t *qb, u64 polls) {
    for (;;) { if (q_reserve(qb, 1)) { q_pub(qb, 1); return; } q_wait_room(qb, 1, polls); }
}

static int qring(int argc, char **argv) {
    u64 acpu = arg(argc, argv, 2, 0), bcpu = arg(argc, argv, 3, 1), esz = arg(argc, argv, 4, 64);
    u64 b = arg(argc, argv, 5, 64), n = arg(argc, argv, 6, 4194304), pp = arg(argc, argv, 7, 0);
    u64 polls = arg(argc, argv, 8, 1000000), fence = arg(argc, argv, 9, 1), cap = arg(argc, argv, 10, 4096);
    u64 nt = arg(argc, argv, 11, 0);
    if (b < 1 || b > 4096 || b > cap) return 88;
    n = n / b * b;
    qring_t q, qb;
    q_make(&q, cap, esz, (int)fence);
    q_make(&qb, 64, 8, (int)fence);
    volatile u64 *res = map(4096, 3);
    populate((void *)res, 4096);
    pid_t pid = fork();
    if (pid == 0) {
        pin((int)bcpu);
        res[3] = 1;
        u64 s = 0, bad = 0, sum = 0;
        while (s < n) {
            if (!q_wait(&q, polls)) continue;
            u64 k = q_peek(&q, 4096);
            for (u64 i = 0; i < k; i++) {
                sum += q_rd(q_at(&q, i), esz);
                u64 want = s + i;
                if (esz < 8) want &= 0xffffffffull;
                if (q_first != want) bad++;
            }
            q_rel(&q, k);
            s += k;
            if (pp && s % b == 0) q_echo(&qb, polls);
        }
        res[0] = bad; res[1] = sum; res[2] = 1;
        _exit(0);
    }
    pin((int)acpu);
    spin_until(&res[3], 1);
    u64 t0 = now_ns();
    for (u64 s = 0; s < n;) {
        if (q_wait_room(&q, b, polls) < b) continue;
        u64 k = q_reserve(&q, b);
        if (nt) for (u64 i = 0; i < k; i++) q_wr_nt(q_slot(&q, i), esz, s + i);
        else for (u64 i = 0; i < k; i++) q_wr(q_slot(&q, i), esz, s + i);
        q_pub(&q, k);
        s += k;
        if (pp) q_echo_wait(&qb, polls);
    }
    spin_until(&res[2], 1);
    u64 t1 = now_ns();
    waitpid(pid, 0, 0);
    u64 ns = t1 - t0, nb = n / b;
    printf("xe_sys bench=qring a_cpu=%llu b_cpu=%llu esz=%llu b=%llu pp=%llu polls=%llu fence=%llu cap=%llu nt=%llu lang=c ns=%.2f ns_rec=%.2f mrec_s=%.2f",
           (unsigned long long)acpu, (unsigned long long)bcpu, (unsigned long long)esz, (unsigned long long)b, (unsigned long long)pp,
           (unsigned long long)polls, (unsigned long long)fence, (unsigned long long)cap, (unsigned long long)nt, fx(ns, nb), fx(ns, n), ns ? (double)(n * 100000 / ns) / 100.0 : 0);
    if (pp) printf(" oneway_ns=%.2f", fx(ns, nb * 2));
    printf(" sleeps_k=%.2f err=%llu\n", fx(*QW(&q, 136) * 1000, nb), (unsigned long long)(res[0] + (1 - res[2])));
    return 0;
}

// The byte arena: a qring_t with esz 1.
static u64 a_pad(qring_t *a, u64 h, u64 len) {
    u64 s = a->mask + 1, at = h & a->mask;
    return at + len <= s ? 0 : s - at;
}
static int a_nt;
static u64 a_put(qring_t *a, u64 len) {
    if (a_nt) len = (len + 63) & ~63ull;
    u64 need = a_pad(a, a->ph, len) + len;
    if (q_free(a, need) < need) return ~0ull;
    u64 off = a->ph + need - len;
    a->ph += need;
    *QW(a, 0) = a->ph;
    return off;
}
static void a_rel(qring_t *a, u64 e) {
    a->ct = e;
    *QW(a, 64) = e;
    q_kick(a, 64, 192, 384);
}

static int qarena(int argc, char **argv) {
    u64 acpu = arg(argc, argv, 2, 0), bcpu = arg(argc, argv, 3, 1), n = arg(argc, argv, 4, 1048576);
    u64 lmin = arg(argc, argv, 5, 100), lmax = arg(argc, argv, 6, 600), b = arg(argc, argv, 7, 64);
    u64 polls = arg(argc, argv, 8, 1000000), size = arg(argc, argv, 9, 4194304), nt = arg(argc, argv, 10, 0);
    if (b < 1 || b > 1024 || lmin < 1 || lmax < lmin || lmax > 3840) return 88;
    n = n / b * b;
    qring_t q, a;
    q_make(&q, 4096, 16, 1);
    q_make(&a, size, 1, 1);
    volatile u64 *res = map(4096, 3);
    populate((void *)res, 4096);
    pid_t pid = fork();
    if (pid == 0) {
        pin((int)bcpu);
        res[3] = 1;
        u64 s = 0, sum = 0;
        while (s < n) {
            if (!q_wait(&q, polls)) continue;
            u64 k = q_peek(&q, 4096), end = 0;
            for (u64 i = 0; i < k; i++) {
                volatile u64 *e = (volatile u64 *)q_at(&q, i);
                u64 off = e[0], len = e[1];
                const char *w = a.b + QX_HDR + (off & a.mask);
                u64 j = 0;
                for (; j + 8 <= len; j += 8) sum += *(volatile u64 *)(w + j);
                for (; j < len; j++) sum += *(volatile unsigned char *)(w + j);
                end = off + len;
            }
            a_rel(&a, end);
            q_rel(&q, k);
            s += k;
        }
        res[1] = sum; res[2] = 1;
        _exit(0);
    }
    pin((int)acpu);
    spin_until(&res[3], 1);
    u64 t0 = now_ns(), rng = 88172645463325252ull, bytes = 0;
    for (u64 s = 0; s < n;) {
        if (q_wait_room(&q, b, polls) < b) continue;
        u64 k = q_reserve(&q, b);
        for (u64 i = 0; i < k; i++) {
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
            u64 len = lmax > lmin ? lmin + rng % (lmax - lmin) : lmin;
            u64 off;
            a_nt = (int)nt;
            u64 l2 = nt ? (len + 63) & ~63ull : len;
            while ((off = a_put(&a, len)) == ~0ull) q_wait_room(&a, a_pad(&a, a.ph, l2) + l2, polls);
            char *w = a.b + QX_HDR + (off & a.mask);
            u64 j = 0;
            if (nt) {
                for (; j < len; j += 8) _mm_stream_si64((long long *)(w + j), (long long)(off + j));
                for (; j < l2; j += 8) _mm_stream_si64((long long *)(w + j), 0);
                q_ntpend = 1;
            } else {
                for (; j + 8 <= len; j += 8) *(volatile u64 *)(w + j) = off + j;
            }
            for (; j < len; j++) *(volatile unsigned char *)(w + j) = (unsigned char)off;
            volatile u64 *e = (volatile u64 *)q_slot(&q, i);
            e[0] = off; e[1] = len;
            bytes += len;
        }
        q_pub(&q, k);
        s += k;
    }
    spin_until(&res[2], 1);
    u64 t1 = now_ns();
    waitpid(pid, 0, 0);
    u64 ns = t1 - t0;
    printf("xe_sys bench=qarena a_cpu=%llu b_cpu=%llu lmin=%llu lmax=%llu b=%llu polls=%llu size=%llu nt=%llu lang=c ns=%.2f ns_rec=%.2f gbs=%.2f err=%llu\n",
           (unsigned long long)acpu, (unsigned long long)bcpu, (unsigned long long)lmin, (unsigned long long)lmax, (unsigned long long)b,
           (unsigned long long)polls, (unsigned long long)size, (unsigned long long)nt, fx(ns, n / b), fx(ns, n), ns ? (double)(bytes * 100 / ns) / 100.0 : 0,
           (unsigned long long)(1 - res[2]));
    return 0;
}

// The barrier: participant i's block at 512 + 128 i (generation @0, flag
// @8, sleeps @16, timeouts @24, wakes @32), the release word at 2560.
static char *qb_sh;
#define QB(i, k) ((volatile u64 *)(qb_sh + 512 + 128 * (i) + (k)))
#define QBREL ((volatile u64 *)(qb_sh + 2560))

static void qb_sleepon(volatile u64 *w, u64 seen, int me, u64 flv) {
    *QB(me, 8) = flv;
    _mm_mfence();
    if ((u32)*w == (u32)seen) {
        *QB(me, 16) += 1;
        struct timespec ts = {q_backstop / 1000000000, q_backstop % 1000000000};
        long e = syscall(SYS_futex, w, FUTEX_WAIT, (u32)seen, &ts, 0, 0);
        if (e != 0 && errno == ETIMEDOUT) *QB(me, 24) += 1;
    }
    *QB(me, 8) = 0;
}
static void qb_spin(volatile u64 *w, u64 g, int me, u64 flv, u64 polls) {
    u64 x = *w;
    for (u64 k = 0; x < g && k < polls; k++) { _mm_pause(); x = *w; }
    while (x < g) { qb_sleepon(w, x, me, flv); x = *w; }
}
static void qb_bar(int p, int me, int kind, u64 g, u64 polls) {
    *QB(me, 0) = g;
    _mm_mfence();
    for (int j = 0; j < p; j++)
        if (j != me && *QB(j, 8) == g * 32 + me + 1) {
            syscall(SYS_futex, QB(me, 0), FUTEX_WAKE, 0x7fffffff, 0, 0, 0);
            *QB(me, 32) += 1;
            break;
        }
    if (kind == 1 && me != 0) { qb_spin(QBREL, g, me, g * 32 + 17, polls); return; }
    for (int j = 0; j < p; j++) if (j != me) qb_spin(QB(j, 0), g, me, g * 32 + j + 1, polls);
    if (kind == 1) {
        *QBREL = g;
        _mm_mfence();
        for (int j = 1; j < p; j++)
            if (*QB(j, 8) == g * 32 + 17) {
                syscall(SYS_futex, QBREL, FUTEX_WAKE, 0x7fffffff, 0, 0, 0);
                *QB(0, 32) += 1;
                break;
            }
    }
}

static int qbar(int argc, char **argv) {
    int p = (int)arg(argc, argv, 2, 2);
    u64 rounds = arg(argc, argv, 3, 1000000);
    int kind = (int)arg(argc, argv, 4, 0);
    u64 polls = arg(argc, argv, 5, 1000000000);
    int cpus[16];
    if (p < 2 || p > 16) return 88;
    for (int i = 0; i < p; i++) cpus[i] = (int)arg(argc, argv, 6 + i, i);
    qb_sh = map(4096, 3);
    populate(qb_sh, 4096);
    int me = 0;
    for (int i = 1; i < p; i++) if (fork() == 0) { me = i; break; }
    pin(cpus[me]);
    qb_bar(p, me, kind, 1, polls);
    u64 t0 = now_ns(), c0 = cpu_ns();
    for (u64 g = 2; g < rounds + 2; g++) qb_bar(p, me, kind, g, polls);
    u64 t1 = now_ns(), c1 = cpu_ns();
    if (me) _exit(0);
    for (int i = 1; i < p; i++) wait(0);
    u64 sl = 0, to = 0;
    for (int i = 0; i < p; i++) { sl += *QB(i, 16); to += *QB(i, 24); }
    printf("xe_sys bench=qbar p=%d cpus=", p);
    for (int i = 0; i < p; i++) printf("%s%d", i ? "," : "", cpus[i]);
    printf(" kind=%s polls=%llu lang=c ns=%.2f cpu_ns=%.2f sleeps_k=%.2f touts=%llu err=0\n", kind ? "central" : "flat",
           (unsigned long long)polls, fx(t1 - t0, rounds), fx(c1 - c0, rounds), fx(sl * 1000, rounds), (unsigned long long)to);
    return 0;
}

static u64 tsc_per_us(void) {
    u64 n0 = now_ns(), t0 = __rdtsc();
    while (now_ns() - n0 < 20000000) {}
    u64 dn = now_ns() - n0, dt = __rdtsc() - t0;
    return dt * 1000 / dn;
}
static inline u64 rdtsc_f(void) { _mm_lfence(); return __rdtsc(); }

static int qwake(int argc, char **argv) {
    u64 acpu = arg(argc, argv, 2, 0), bcpu = arg(argc, argv, 3, 1), rounds = arg(argc, argv, 4, 2000), mode = arg(argc, argv, 5, 0);
    u64 polls = mode == 1 ? 1000000000 : 0;
    q_backstop = 50000000;
    qring_t q, qb;
    q_make(&q, 64, 8, 1);
    q_make(&qb, 64, 8, 1);
    u64 tpus = tsc_per_us();
    volatile u64 *res = map(4096, 3);
    populate((void *)res, 4096);
    pid_t pid = fork();
    if (pid == 0) {
        pin((int)bcpu);
        u64 sum = 0, mn = ~0ull;
        for (u64 s = 0; s < rounds;) {
            if (!q_wait(&q, polls) || !q_peek(&q, 1)) continue;
            u64 ts = *(volatile u64 *)q_at(&q, 0);
            u64 d = rdtsc_f() - ts;
            q_rel(&q, 1);
            sum += d;
            if (d < mn) mn = d;
            s++;
            if (q_reserve(&qb, 1)) q_pub(&qb, 1);
        }
        res[0] = sum; res[1] = mn; res[2] = 1;
        _exit(0);
    }
    pin((int)acpu);
    for (u64 r = 0; r < rounds; r++) {
        if (mode == 0) {
            while (*QW(&q, 136) <= r) _mm_pause();
            u64 t0 = now_ns();
            while (now_ns() - t0 < 20000) {}
        } else {
            u64 t0 = now_ns();
            while (now_ns() - t0 < 2000) {}
        }
        if (q_reserve(&q, 1)) { *(volatile u64 *)q_slot(&q, 0) = rdtsc_f(); q_pub(&q, 1); }
        q_echo_wait(&qb, 1000000000);
    }
    spin_until(&res[2], 1);
    waitpid(pid, 0, 0);
    printf("xe_sys bench=qwake a_cpu=%llu b_cpu=%llu wait=%s lang=c ns=%.2f min_ns=%.2f touts=%llu err=%llu\n",
           (unsigned long long)acpu, (unsigned long long)bcpu, mode ? "spin" : "futex",
           (double)(res[0] * 100000 / tpus / rounds) / 100.0, (double)(res[1] * 100000 / tpus) / 100.0,
           (unsigned long long)*QW(&q, 144), (unsigned long long)(1 - res[2]));
    return 0;
}

// qloop: both ends in one process (see xe_ringbench.tl), cpu_ns per entry.
static int qloop(int argc, char **argv) {
    u64 cpu = arg(argc, argv, 2, 0), esz = arg(argc, argv, 3, 64), b = arg(argc, argv, 4, 64), n = arg(argc, argv, 5, 4194304);
    u64 run = arg(argc, argv, 6, 1), nt = arg(argc, argv, 7, 0), cap = arg(argc, argv, 8, 4096);
    if (b < 1 || b > 4096 || b > cap) return 88;
    n = n / b * b;
    qring_t q;
    q_make(&q, cap, esz, 1);
    pin((int)cpu);
    u64 c0 = cpu_ns(), t0 = now_ns(), sum = 0, bad = 0;
    for (u64 s = 0; s < n;) {
        u64 k = q_reserve(&q, b);
        if (nt) for (u64 i = 0; i < k; i++) q_wr_nt(q_slot(&q, i), esz, s + i);
        else for (u64 i = 0; i < k; i++) q_wr(q_slot(&q, i), esz, s + i);
        q_pub(&q, k);
        u64 m = q_peek(&q, 4096);
        for (u64 i = 0; i < m; i++) {
            sum += q_rd(q_at(&q, i), esz);
            u64 want = s + i;
            if (esz < 8) want &= 0xffffffffull;
            if (q_first != want) bad++;
        }
        q_rel(&q, m);
        s += k;
    }
    u64 c1 = cpu_ns(), t1 = now_ns();
    printf("xe_sys bench=qloop a_cpu=%llu esz=%llu b=%llu cap=%llu nt=%llu run=%llu lang=c ns=%.2f cpu_ns=%.2f err=%llu\n",
           (unsigned long long)cpu, (unsigned long long)esz, (unsigned long long)b, (unsigned long long)cap, (unsigned long long)nt,
           (unsigned long long)run, fx(t1 - t0, n), fx(c1 - c0, n), (unsigned long long)(bad + (sum & 0)));
    return 0;
}

// qaloop: qarena's two sides in one process, cpu_ns per record.
static int qaloop(int argc, char **argv) {
    u64 cpu = arg(argc, argv, 2, 0), n = arg(argc, argv, 3, 1048576), lmin = arg(argc, argv, 4, 100), lmax = arg(argc, argv, 5, 600);
    u64 b = arg(argc, argv, 6, 64), run = arg(argc, argv, 7, 1), nt = arg(argc, argv, 8, 0), size = arg(argc, argv, 9, 4194304);
    if (b < 1 || b > 1024 || lmin < 1 || lmax < lmin || lmax > 3840) return 88;
    n = n / b * b;
    qring_t q, a;
    q_make(&q, 4096, 16, 1);
    q_make(&a, size, 1, 1);
    a_nt = (int)nt;
    pin((int)cpu);
    u64 c0 = cpu_ns(), t0 = now_ns(), rng = 88172645463325252ull, bytes = 0, sum = 0;
    for (u64 s = 0; s < n;) {
        u64 k = q_reserve(&q, b);
        for (u64 i = 0; i < k; i++) {
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
            u64 len = lmax > lmin ? lmin + rng % (lmax - lmin) : lmin;
            u64 l2 = nt ? (len + 63) & ~63ull : len;
            u64 off = a_put(&a, len);
            if (off == ~0ull) return 89;
            char *w = a.b + QX_HDR + (off & a.mask);
            u64 j = 0;
            if (nt) {
                for (; j < len; j += 8) _mm_stream_si64((long long *)(w + j), (long long)(off + j));
                for (; j < l2; j += 8) _mm_stream_si64((long long *)(w + j), 0);
                q_ntpend = 1;
            } else {
                for (; j + 8 <= len; j += 8) *(volatile u64 *)(w + j) = off + j;
                for (; j < len; j++) *(volatile unsigned char *)(w + j) = (unsigned char)off;
            }
            volatile u64 *e = (volatile u64 *)q_slot(&q, i);
            e[0] = off; e[1] = len;
            bytes += len;
        }
        q_pub(&q, k);
        u64 m = q_peek(&q, 4096), end = 0;
        for (u64 i = 0; i < m; i++) {
            volatile u64 *e = (volatile u64 *)q_at(&q, i);
            u64 off = e[0], len = e[1];
            const char *w = a.b + QX_HDR + (off & a.mask);
            u64 j = 0;
            for (; j + 8 <= len; j += 8) sum += *(volatile u64 *)(w + j);
            for (; j < len; j++) sum += *(volatile unsigned char *)(w + j);
            end = off + len;
        }
        a_rel(&a, end);
        q_rel(&q, m);
        s += k;
    }
    u64 c1 = cpu_ns(), t1 = now_ns();
    printf("xe_sys bench=qaloop a_cpu=%llu lmin=%llu lmax=%llu b=%llu size=%llu nt=%llu run=%llu lang=c ns=%.2f cpu_ns=%.2f gbs=%.2f err=%llu\n",
           (unsigned long long)cpu, (unsigned long long)lmin, (unsigned long long)lmax, (unsigned long long)b, (unsigned long long)size,
           (unsigned long long)nt, (unsigned long long)run, fx(t1 - t0, n), fx(c1 - c0, n), (double)(bytes * 100 / (c1 - c0 + 1)) / 100.0,
           (unsigned long long)(sum & 0));
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 88;
    if (!strcmp(argv[1], "probe")) return probe(argc, argv);
    if (!strcmp(argv[1], "bal")) return bal(argc, argv);
    if (!strcmp(argv[1], "ring")) return ring(argc, argv);
    if (!strcmp(argv[1], "bar")) return bar(argc, argv);
    if (!strcmp(argv[1], "fault")) return fault(argc, argv);
    if (!strcmp(argv[1], "qring")) return qring(argc, argv);
    if (!strcmp(argv[1], "qarena")) return qarena(argc, argv);
    if (!strcmp(argv[1], "qbar")) return qbar(argc, argv);
    if (!strcmp(argv[1], "qwake")) return qwake(argc, argv);
    if (!strcmp(argv[1], "qloop")) return qloop(argc, argv);
    if (!strcmp(argv[1], "qaloop")) return qaloop(argc, argv);
    return 88;
}
