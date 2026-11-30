// tests/conc/hw/px_nap.c: cc -O2 -o px_nap px_nap.c; ./px_nap RECORDS WORK_US FENCE REC_BYTES
// (FENCE 0 the code as it is, 1 mfence in the publish, 2 a detector check
// with the nap's load before its store). Measures how often the hardware
// takes the wake src-tl/tests/mc_px.tl px_nap_lost shows the model allows.
// The TL_PAR publish/nap handshake (node/import.tl imp_px_pub, imp_px_nap)
// on real hardware: a committer process waits for M records in order (8
// sched_yield looks, then naps of at most 500 us on the record's state with
// the wake word set), a worker process publishes each after a random work
// time, waking the committer when its load of the wake word names that
// record. A nap that times out with the record already published is a
// lost wake. FENCE=1: mfence in the publish between the store and the load.
#define _GNU_SOURCE
#include <linux/futex.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>

#define CB() asm volatile("" ::: "memory")
static long fx(volatile uint64_t *a, int op, uint32_t v, struct timespec *t) {
    return syscall(SYS_futex, (void *)a, op, v, t, 0, 0);
}
static uint64_t now_ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000000000ull + t.tv_nsec; }
static void pin(int c) { cpu_set_t s; CPU_ZERO(&s); CPU_SET(c, &s); sched_setaffinity(0, sizeof s, &s); }

int main(int argc, char **argv) {
    long m = argc > 1 ? atol(argv[1]) : 200000;
    long work = argc > 2 ? atol(argv[2]) : 20;      // mean work per record, ns * 1000 (us)
    int fence = argc > 3 ? atoi(argv[3]) : 0;
    long rec = argc > 4 ? atol(argv[4]) : 0;          // record bytes the worker writes just before its publish
    long ring = 256l << 20;
    volatile uint64_t *rg = mmap(0, ring, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    for (long j = 0; j < ring / 8; j += 512) rg[j] = 1;
    volatile uint64_t *mem = mmap(0, (m + 16) * 8, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    volatile uint64_t *wk = mem;           // the wake word
    volatile uint64_t *st = mem + 8;       // the records' states
    volatile uint8_t *woke = mmap(0, m + 64, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    pid_t p = fork();
    if (p == 0) {
        pin(2);
        unsigned s = 12345;
        for (long i = 0; i < m; i++) {
            s = s * 1103515245 + 12345;
            uint64_t d = (uint64_t)(s >> 8) % (2 * work * 1000 + 1);
            uint64_t t0 = now_ns();
            while (now_ns() - t0 < d) CB();
            static long off = 0;
            for (long j = 0; j < rec / 8; j++) rg[(off + j) % (ring / 8)] = i;   // the record (exec_par_run)
            off = (off + rec / 8 + 4096) % (ring / 8);
            CB();
            st[i] = 2; CB();                                   // store64(h, v)
            if (fence) asm volatile("mfence" ::: "memory");
            if (*wk == (uint64_t)(uintptr_t)&st[i]) { woke[i] = 1; fx(&st[i], FUTEX_WAKE, 1, 0); }
        }
        _exit(0);
    }
    pin(1);
    long naps = 0, lost = 0, late = 0, noise = 0;
    uint64_t lost_ns = 0;
    for (long i = 0; i < m; i++) {
        int look = 0;
        while (st[i] == 0) {
            if (++look <= 8) { sched_yield(); continue; }
            naps++;
            int z = 1;
            if (fence == 2) { z = st[i] == 0; CB(); }        // detector check: the load first (broken order)
            *wk = (uint64_t)(uintptr_t)&st[i]; CB();         // store64(wk, h)
            if (fence != 2) z = st[i] == 0;                  // if load64(h) == 0
            if (z) {
                struct timespec t = {0, 500000};
                uint64_t t0 = now_ns();
                long r = fx(&st[i], FUTEX_WAIT, 0, &t);
                if (r == -1 && errno == ETIMEDOUT) {
                    if (st[i] != 0) {
                        // published while it slept: a wake the worker never sent is lost
                        // (it read the wake word before this store reached memory);
                        // one it sent and the kernel did not deliver in time is the VM's
                        usleep(1000);
                        if (woke[i] == 0) { lost++; lost_ns += now_ns() - t0; } else noise++;
                    } else late++;
                }
            }
            *wk = 0; CB();
        }
    }
    waitpid(p, 0, 0);
    printf("rec %ld records %ld work_us %ld fence %d naps %ld lost %ld (%.4f%% of naps, 1 per %.0f records) late %ld woken_late %ld lost_ms %.1f\n",
           rec, m, work, fence, naps, lost, naps ? 100.0 * lost / naps : 0.0, lost ? (double)m / lost : 0.0, late, noise, lost_ns / 1e6);
    return 0;
}
