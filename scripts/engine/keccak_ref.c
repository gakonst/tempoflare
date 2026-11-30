// keccak_ref.c: C keccak-256 throughput reference for the engine cost model.
// The compact Keccak-f[1600] loop of tiny_sha3 / keccak-tiny (round
// constants, rho offsets and pi lanes as in FIPS 202), compiled
// -O3 -march=native: an "ordinary good C" baseline for tl's keccak.
//   keccak_ref MS   prints hashes/s at 32, 64, 136, 532 bytes (one core)
// Self-test: keccak256("") must be c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470.
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <stdlib.h>
static const uint64_t RC[24] = {
 0x0000000000000001ULL,0x0000000000008082ULL,0x800000000000808aULL,0x8000000080008000ULL,
 0x000000000000808bULL,0x0000000080000001ULL,0x8000000080008081ULL,0x8000000000008009ULL,
 0x000000000000008aULL,0x0000000000000088ULL,0x0000000080008009ULL,0x000000008000000aULL,
 0x000000008000808bULL,0x800000000000008bULL,0x8000000000008089ULL,0x8000000000008003ULL,
 0x8000000000008002ULL,0x8000000000000080ULL,0x000000000000800aULL,0x800000008000000aULL,
 0x8000000080008081ULL,0x8000000000008080ULL,0x0000000080000001ULL,0x8000000080008008ULL};
static const int ROTC[24] = {1,3,6,10,15,21,28,36,45,55,2,14,27,41,56,8,25,43,62,18,39,61,20,44};
static const int PILN[24] = {10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1};
#define ROTL(x,y) (((x)<<(y))|((x)>>(64-(y))))
static inline void kf(uint64_t st[25]) {
  uint64_t t, bc[5];
  for (int r = 0; r < 24; r++) {
    for (int i = 0; i < 5; i++) bc[i] = st[i]^st[i+5]^st[i+10]^st[i+15]^st[i+20];
    for (int i = 0; i < 5; i++) { t = bc[(i+4)%5] ^ ROTL(bc[(i+1)%5],1); for (int j = 0; j < 25; j += 5) st[j+i] ^= t; }
    t = st[1];
    for (int i = 0; i < 24; i++) { int j = PILN[i]; bc[0] = st[j]; st[j] = ROTL(t, ROTC[i]); t = bc[0]; }
    for (int j = 0; j < 25; j += 5) { for (int i = 0; i < 5; i++) bc[i] = st[j+i];
      for (int i = 0; i < 5; i++) st[j+i] ^= (~bc[(i+1)%5]) & bc[(i+2)%5]; }
    st[0] ^= RC[r];
  }
}
static void keccak256(const uint8_t *in, size_t n, uint8_t out[32]) {
  uint64_t st[25] = {0};
  while (n >= 136) { for (int i = 0; i < 17; i++) { uint64_t w; memcpy(&w, in + 8*i, 8); st[i] ^= w; } kf(st); in += 136; n -= 136; }
  uint8_t blk[136] = {0}; memcpy(blk, in, n); blk[n] ^= 0x01; blk[135] ^= 0x80;
  for (int i = 0; i < 17; i++) { uint64_t w; memcpy(&w, blk + 8*i, 8); st[i] ^= w; }
  kf(st); memcpy(out, st, 32);
}
static double now(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec+t.tv_nsec*1e-9; }
int main(int argc, char **argv) {
  double ms = argc > 1 ? atof(argv[1]) : 300;
  uint8_t out[32], buf[600]; for (int i = 0; i < 600; i++) buf[i] = i * 7;
  keccak256((const uint8_t*)"", 0, out);
  static const uint8_t ex[4] = {0xc5,0xd2,0x46,0x01};
  if (memcmp(out, ex, 4)) { printf("keccak_ref: SELF-TEST FAIL\n"); return 1; }
  int sizes[4] = {32, 64, 136, 532};
  printf("keccak_ref(C -O3 -march=native):");
  for (int s = 0; s < 4; s++) {
    long n = 0; double t0 = now(), t;
    do { for (int k = 0; k < 10000; k++) { keccak256(buf, sizes[s], out); buf[0] ^= out[0]; } n += 10000; t = now(); } while ((t - t0) * 1000 < ms);
    printf(" %d B %.0f /s,", sizes[s], n / (t - t0));
  }
  printf(" sink %d\n", out[0]);
  return 0;
}
