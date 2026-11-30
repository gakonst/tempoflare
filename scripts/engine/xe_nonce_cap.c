// xe_nonce_cap.c: the expiring-nonce replay set at a given capacity and
// load, in C (the floor), for sizing the ring past TIP-1093's 3,000,000
// (docs/ENGINE.md section 10, "The expiring-nonce ring").
//
//   xe_nonce_cap MODE CAP RATE WIN LONG_PPM PF OPS SEED
//
// MODE ring: the protocol's ring (NonceManager::check_and_mark_expiring_
//   nonce, TIP-1009/1093): CAP slots of 32-byte hashes, a u64 expiry column
//   beside it and the seen table of src-tl/xe/xe_kern.tl (8-byte cells, tag
//   | pos+1, open addressing, linear probing, backward-shift deletion, 2^k
//   cells at load <= 0.36). A transaction evicts ring[ptr] when its expiry
//   has passed and is refused (ExpiringNonceSetFull) otherwise, the pointer
//   then staying where it is.
// MODE bucket: the alternative of section 10 (c): the same seen table and
//   a slab of CAP live entries, each entry filed under its expiry second
//   (512 buckets by valid_before mod 512); when the block time reaches
//   second s, bucket s is drained (every entry's cell deleted, its slot
//   freed). A transaction is refused only when CAP entries are live.
// RATE: offered transactions per simulated second (block time =
//   floor(n / RATE)). WIN: valid_before - now of every transaction, in s;
//   LONG_PPM of them (per million) use 300 s (the protocol's maximum).
// PF: transactions ahead whose home cells are prefetched (0: none).
// OPS: timed transactions, after a warm-up of max(CAP, 2 * RATE * WIN)
// transactions that brings the set to its steady state.
// Prints: xe_nonce_cap mode= cap= rate= win= long_ppm= pf= cells= mib=
//   ns_op= (per offered transaction) refused= (fraction) accepted_tps=
//   (accepted per simulated second) live= (entries at the end) probes=
// Build: cc -O2 -march=native xe_nonce_cap.c -o xe_nonce_cap
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>

#define NB 512

static double now_s(void) {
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
static void *amap(size_t n) {
    void *p = mmap(0, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) { perror("mmap"); exit(1); }
    madvise(p, n, MADV_HUGEPAGE);
    madvise(p, n, 23 /* MADV_POPULATE_WRITE */);
    return p;
}

static uint64_t cap, mask, pb, pmask, probes;
static uint64_t *tab;    // seen cells: (h0 >> pb << pb) | (pos + 1)
static uint64_t *hs;     // cap x 32-byte hashes (the ring, or the slab)
static uint64_t *ex;     // cap expiries

static inline uint64_t home(uint64_t h0) { return (h0 >> pb) & mask; }
static inline uint64_t find(uint64_t h0) {
    uint64_t i = home(h0);
    for (;;) {
        probes++;
        uint64_t c = tab[i];
        if (c == 0) return 0;
        if ((c >> pb) == (h0 >> pb) && hs[4 * ((c & pmask) - 1)] == h0) return i + 1;
        i = (i + 1) & mask;
    }
}
static inline void del(uint64_t h0, uint64_t pos) {
    uint64_t i = home(h0);
    for (;;) {
        probes++;
        if (tab[i] == 0) { fprintf(stderr, "missing\n"); exit(2); }
        if ((tab[i] & pmask) == pos + 1) break;
        i = (i + 1) & mask;
    }
    uint64_t j = i;
    for (;;) {
        j = (j + 1) & mask;
        if (tab[j] == 0) break;
        uint64_t k = (tab[j] >> pb) & mask;
        if ((j > i && (k <= i || k > j)) || (j < i && (k <= i && k > j))) { tab[i] = tab[j]; i = j; }
    }
    tab[i] = 0;
}
static inline void put(uint64_t h0, uint64_t pos) {
    uint64_t i = home(h0);
    while (tab[i] != 0) { probes++; i = (i + 1) & mask; }
    tab[i] = (h0 >> pb << pb) | (pos + 1);
}
static inline void pfl(uint64_t h0) { __builtin_prefetch(&tab[home(h0)], 1, 3); }

// bucket mode: per-expiry-second lists of slab slots, a free stack
static uint32_t *bk[NB];
static uint64_t bn[NB], bc[NB];
static uint32_t *fr;
static uint64_t nfree, drained_to;

static void bpush(uint64_t b, uint32_t s) {
    if (bn[b] == bc[b]) {
        bc[b] = bc[b] ? 2 * bc[b] : 1024;
        bk[b] = realloc(bk[b], bc[b] * 4);
        if (!bk[b]) { perror("realloc"); exit(1); }
    }
    bk[b][bn[b]++] = s;
}
static void bdrain(uint64_t t, int pf) {
    // every bucket of a second in (drained_to, t]: their entries have expired
    while (drained_to < t) {
        drained_to++;
        uint64_t b = drained_to % NB, n = bn[b];
        uint32_t *l = bk[b];
        for (uint64_t j = 0; j < n; j++) {
            if (pf && j + pf < n) pfl(hs[4 * l[j + pf]]);
            uint32_t s = l[j];
            if (ex[s] != drained_to) { fprintf(stderr, "bucket\n"); exit(3); }
            del(hs[4 * s], s);
            ex[s] = 0;
            fr[nfree++] = s;
        }
        bn[b] = 0;
    }
}

int main(int argc, char **argv) {
    if (argc < 9) { fprintf(stderr, "usage: xe_nonce_cap MODE CAP RATE WIN LONG_PPM PF OPS SEED\n"); return 1; }
    int bucket = strcmp(argv[1], "bucket") == 0;
    if (!bucket && strcmp(argv[1], "ring") != 0) return 1;
    cap = strtoull(argv[2], 0, 10);
    uint64_t rate = strtoull(argv[3], 0, 10), win = strtoull(argv[4], 0, 10);
    uint64_t lppm = strtoull(argv[5], 0, 10);
    int pf = atoi(argv[6]); if (pf > 48) pf = 48;
    uint64_t ops = strtoull(argv[7], 0, 10), rng = strtoull(argv[8], 0, 10) * 1000003 + 1;
    if (cap < 1 || cap > 0xffffffffull || rate < 1 || win < 1 || win > 300) return 1;
    pb = 1; while ((1ull << pb) <= cap) pb++;
    pmask = (1ull << pb) - 1;
    uint64_t cells = 1; while (cells * 36 < cap * 100) cells <<= 1;   // load <= 0.36
    mask = cells - 1;
    if (__builtin_ctzll(cells) + pb > 64) return 1;
    tab = amap(cells * 8);
    hs = amap(cap * 32);
    ex = amap(cap * 8);
    double mib = (cells * 8 + cap * 40) / 1048576.0;
    if (bucket) {
        fr = amap(cap * 4);
        for (uint64_t s = 0; s < cap; s++) fr[s] = (uint32_t)(cap - 1 - s);
        nfree = cap;
        mib += cap * 8 / 1048576.0;   // the free stack and the bucket lists: 4 B a slot each
    }
    const uint64_t t0 = 1800000000;
    drained_to = t0;
    uint64_t q[64];
    for (int k = 0; k < 64; k++) q[k] = sm(&rng) | 1;
    uint64_t ptr = 0, qi = 0, refused = 0, acc = 0, live = 0;
    uint64_t warm = cap; if (2 * rate * win > warm) warm = 2 * rate * win;
    double ta = 0;
    for (uint64_t n = 0; n < warm + ops; n++) {
        if (n == warm) { refused = 0; acc = 0; probes = 0; ta = now_s(); }
        uint64_t t = t0 + n / rate;
        uint64_t w = (lppm && sm(&rng) % 1000000 < lppm) ? 300 : win;
        uint64_t h = q[qi & 63];
        q[qi & 63] = sm(&rng) | 1;
        if (pf) {
            pfl(q[(qi + pf) & 63]);
            if (!bucket) { uint64_t ap = (ptr + pf) % cap; if (ex[ap]) pfl(hs[4 * ap]); }
        }
        qi++;
        if (bucket) {
            bdrain(t, pf);
            if (find(h)) { refused++; continue; }      // a replay (never: random hashes)
            if (nfree == 0) { refused++; continue; }   // CAP live entries
            uint32_t s = fr[--nfree];
            hs[4 * s] = h; hs[4 * s + 1] = n;
            ex[s] = t + w;
            put(h, s);
            bpush((t + w) % NB, s);
            acc++;
        } else {
            if (ex[ptr] > t) { refused++; continue; }  // ExpiringNonceSetFull
            if (find(h)) { refused++; continue; }
            if (ex[ptr]) del(hs[4 * ptr], ptr);
            hs[4 * ptr] = h; hs[4 * ptr + 1] = n;
            ex[ptr] = t + w;
            put(h, ptr);
            if (++ptr == cap) ptr = 0;
            acc++;
        }
    }
    double secs = now_s() - ta;
    if (bucket) live = cap - nfree;
    else { uint64_t tl = t0 + (warm + ops - 1) / rate; for (uint64_t s = 0; s < cap; s++) live += ex[s] > tl; }
    double simsecs = (double)ops / rate;
    printf("xe_nonce_cap mode=%s cap=%llu rate=%llu win=%llu long_ppm=%llu pf=%d cells=%llu mib=%.0f ns_op=%.1f refused=%.4f accepted_tps=%.0f live=%llu probes=%.2f\n",
           bucket ? "bucket" : "ring", (unsigned long long)cap, (unsigned long long)rate, (unsigned long long)win,
           (unsigned long long)lppm, pf, (unsigned long long)cells, mib, secs * 1e9 / ops,
           (double)refused / ops, acc / simsecs, (unsigned long long)live, (double)probes / ops);
    return 0;
}
