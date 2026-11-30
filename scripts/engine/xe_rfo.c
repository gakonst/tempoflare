// xe_rfo.c: a producer writing lines another core holds, with 0, 1 or 2 stack
// stores per data store, optionally after prefetchw: why a stack store between
// payload stores made tl rings 4x slower (docs/engine/xe_topo.md section 4).
// Build: gcc -O2 -march=native -o xe_rfo xe_rfo.c
#define _GNU_SOURCE
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/wait.h>
typedef uint64_t u64;
static void pin(int c){cpu_set_t s;CPU_ZERO(&s);CPU_SET(c,&s);sched_setaffinity(0,sizeof s,&s);}
static u64 now(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1000000000ull+t.tv_nsec;}
// rfo A B KB PP PFW REMOTE: the consumer on B reads every line of a KB region (S copies), then the
// producer on A writes it (8 stores per line + PP stack stores per data store; PFW: prefetchw the
// region first); ns per line of the producer's write phase, median of rounds. REMOTE 0: B skips its read.
int main(int argc,char**argv){
  int a=atoi(argv[1]),b=atoi(argv[2]); u64 kb=atol(argv[3]); int pp=atoi(argv[4]),pfw=atoi(argv[5]),rem=atoi(argv[6]);
  u64 n=kb*1024, lines=n/64; int R=200;
  volatile u64 *ctl=mmap(0,4096,3,MAP_SHARED|MAP_ANONYMOUS,-1,0); char *r=mmap(0,n,3,MAP_SHARED|MAP_ANONYMOUS,-1,0); memset(r,1,n);
  ctl[0]=0; ctl[8]=0;
  if(fork()==0){pin(b); for(int k=1;k<=R;k++){ while(ctl[0]!=(u64)(2*k-1)) __builtin_ia32_pause(); u64 s=0; if(rem) for(u64 i=0;i<n;i+=8) s+=*(volatile u64*)(r+i); ctl[8]=s|1; ctl[0]=2*k; } _exit(0);}
  pin(a); double t[200]; volatile u64 stk[16];
  for(int k=1;k<=R;k++){ ctl[0]=2*k-1; while(ctl[0]!=(u64)(2*k)) __builtin_ia32_pause();
    u64 t0=now();
    if(pfw) for(u64 l=0;l<lines;l++) __builtin_prefetch(r+l*64,1,3);
#define W0(j) e[j]=l+j;
#define W1(j) e[j]=l+j; stk[0]=l;
#define W2(j) e[j]=l+j; stk[0]=l; stk[1]=l;
#define W4(j) e[j]=l+j; stk[0]=l; stk[1]=l; stk[2]=l; stk[3]=l;
#define LOOP(W) for(u64 l=0;l<lines;l++){ volatile u64 *e=(volatile u64*)(r+l*64); W(0) W(1) W(2) W(3) W(4) W(5) W(6) W(7) }
    if(pp==0) LOOP(W0) else if(pp==1) LOOP(W1) else if(pp==2) LOOP(W2) else LOOP(W4)
    __builtin_ia32_mfence();
    t[k-1]=(double)(now()-t0)/lines; }
  wait(0);
  for(int i=0;i<R;i++)for(int j=i+1;j<R;j++)if(t[j]<t[i]){double x=t[i];t[i]=t[j];t[j]=x;}
  printf("rfo a=%d b=%d kb=%llu pp=%d pfw=%d remote=%d ns_line=%.2f\n",a,b,(unsigned long long)kb,pp,pfw,rem,t[R/2]);
  return 0;
}
