// xe_c2c.c: cache-line transfer and wake latency between pinned processes
// (the xe engine's handoff floor). Processes, not threads, as xe runs them.
//   xe_c2c pp A B N        one-line ping-pong A<->B: ns one way (round trip / 2), median of 7 runs
//   xe_c2c matrix CPUS N   pp over every pair of the comma list
//   xe_c2c wake A B N MODE wake latency A -> B, MODE spin|futex: p50/p99 ns from publish to B running
//   xe_c2c stream A B ESZ HOW N   ring stream A -> B, ESZ-byte records, HOW plain|pf|nt|touch (see below)
// Build: gcc -O2 -march=native -o xe_c2c xe_c2c.c. Used by docs/engine/xe_topo.md section 1.
#define _GNU_SOURCE
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <linux/futex.h>
static void pin(int c){cpu_set_t s;CPU_ZERO(&s);CPU_SET(c,&s);if(sched_setaffinity(0,sizeof s,&s)){perror("pin");exit(1);}}
static uint64_t now(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1000000000ull+t.tv_nsec;}
static int cmpd(const void*a,const void*b){double x=*(double*)a,y=*(double*)b;return x<y?-1:x>y;}
static int cmpu(const void*a,const void*b){uint64_t x=*(uint64_t*)a,y=*(uint64_t*)b;return x<y?-1:x>y;}
static volatile uint64_t *shm(size_t n){void*p=mmap(0,n,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);if(p==MAP_FAILED){perror("mmap");exit(1);}memset(p,0,n);return p;}
static double pp(int a,int b,long n){
  volatile uint64_t *w=shm(4096); double r[7];
  for(int k=0;k<7;k++){ w[0]=0; w[8]=0;
    pid_t c=fork(); if(c==0){pin(b); for(long i=1;i<=n;i++){while(w[0]!=(uint64_t)i)__builtin_ia32_pause(); w[8]=i;} _exit(0);}
    pin(a); uint64_t t0=now(); for(long i=1;i<=n;i++){w[0]=i; while(w[8]!=(uint64_t)i)__builtin_ia32_pause();} uint64_t t1=now(); waitpid(c,0,0);
    r[k]=(double)(t1-t0)/n/2; }
  qsort(r,7,sizeof r[0],cmpd); munmap((void*)w,4096); return r[3];
}

// stream A B ESZ MODE: producer on A writes records (ESZ bytes) into a 16 MiB ring in batches of 64,
// publishing a head word per batch; consumer on B reads every word of each record (sum) and releases.
// MODE: plain | pf (consumer prefetches the next batch's lines when it peeks) | nt (producer uses
// non-temporal stores + sfence) | touch (consumer first loads one word per line of the batch, then reads)
#include <immintrin.h>
static double stream(int a,int b,int esz,const char*mode,long nrec){
  size_t cap=(16u<<20)/esz, B=64; volatile uint64_t *ctl=shm(4096); char *ring=(char*)shm((size_t)16<<20);
  int pf=!strcmp(mode,"pf"), nt=!strcmp(mode,"nt"), touch=!strcmp(mode,"touch");
  ctl[0]=0; ctl[8]=0; ctl[16]=0;
  pid_t c=fork(); if(c==0){pin(b); uint64_t tail=0,sum=0; while(tail<(uint64_t)nrec){ uint64_t h; while((h=ctl[0])==tail) __builtin_ia32_pause();
      uint64_t n=h-tail; if(pf){for(uint64_t i=0;i<n;i++){char*e=ring+((tail+i)%cap)*esz; for(int l=0;l<esz;l+=64)_mm_prefetch(e+l,_MM_HINT_T0);}}
      if(touch){uint64_t t=0;for(uint64_t i=0;i<n;i++){char*e=ring+((tail+i)%cap)*esz; for(int l=0;l<esz;l+=64)t+=*(volatile uint64_t*)(e+l);} sum+=t&1;}
      for(uint64_t i=0;i<n;i++){uint64_t*e=(uint64_t*)(ring+((tail+i)%cap)*esz); for(int w=0;w<esz/8;w++)sum+=e[w];}
      tail=h; ctl[8]=tail; } ctl[16]=sum|1; _exit(0);}
  pin(a); uint64_t t0=now(), head=0;
  while(head<(uint64_t)nrec){ while(head+B-ctl[8]>cap) __builtin_ia32_pause();
    for(uint64_t i=0;i<B;i++){char*e=ring+((head+i)%cap)*esz; if(nt){for(int w=0;w<esz;w+=16)_mm_stream_si128((__m128i*)(e+w),_mm_set1_epi64x(head+i));} else {for(int w=0;w<esz/8;w++)((uint64_t*)e)[w]=head+i;}}
    if(nt) _mm_sfence();
    head+=B; ctl[0]=head; }
  while(ctl[16]==0) __builtin_ia32_pause();
  uint64_t t1=now(); waitpid(c,0,0);
  munmap(ring,(size_t)16<<20); munmap((void*)ctl,4096); return (double)(t1-t0)/nrec;
}

int main(int argc,char**argv){
  if(!strcmp(argv[1],"stream")){int a=atoi(argv[2]),b=atoi(argv[3]),esz=atoi(argv[4]);long n=atol(argv[6]);double r[5];for(int k=0;k<5;k++)r[k]=stream(a,b,esz,argv[5],n);qsort(r,5,sizeof r[0],cmpd);printf("xe_c2c mode=stream a=%d b=%d esz=%d how=%s ns_rec=%.2f gbs=%.2f\n",a,b,esz,argv[5],r[2],esz/r[2]);return 0;}
  if(argc<2)return 2;
  if(!strcmp(argv[1],"pp")){int a=atoi(argv[2]),b=atoi(argv[3]);long n=atol(argv[4]);printf("xe_c2c mode=pp a=%d b=%d ns_oneway=%.1f\n",a,b,pp(a,b,n));return 0;}
  if(!strcmp(argv[1],"matrix")){int cp[64],m=0;char*s=strdup(argv[2]);for(char*t=strtok(s,",");t;t=strtok(0,","))cp[m++]=atoi(t);long n=atol(argv[3]);
    printf("xe_c2c matrix ns_oneway (rows a, cols b)\n     ");for(int j=0;j<m;j++)printf("%6d",cp[j]);printf("\n");
    for(int i=0;i<m;i++){printf("%4d ",cp[i]);for(int j=0;j<m;j++){if(i==j){printf("%6s","-");continue;}printf("%6.0f",pp(cp[i],cp[j],n));fflush(stdout);}printf("\n");}return 0;}
  if(!strcmp(argv[1],"wake")){int a=atoi(argv[2]),b=atoi(argv[3]);long n=atol(argv[4]);int fx=!strcmp(argv[5],"futex");
    volatile uint64_t *w=shm(4096); uint64_t *lat=(uint64_t*)shm(n*8+4096);
    pid_t c=fork(); if(c==0){pin(b); for(long i=1;i<=n;i++){
        if(fx){ while(w[0]!=(uint64_t)i) syscall(SYS_futex,(uint32_t*)&w[0],FUTEX_WAIT,(uint32_t)(i-1),0,0,0); }
        else { while(w[0]!=(uint64_t)i) __builtin_ia32_pause(); }
        lat[i-1]=now()-w[8]; w[16]=i; } _exit(0);}
    pin(a); for(long i=1;i<=n;i++){ uint64_t t=now()+ (fx?50000:20000); while(now()<t) {}
        w[8]=now(); __atomic_store_n(&w[0],(uint64_t)i,__ATOMIC_SEQ_CST); if(fx) syscall(SYS_futex,(uint32_t*)&w[0],FUTEX_WAKE,1,0,0,0);
        while(w[16]!=(uint64_t)i) __builtin_ia32_pause(); }
    waitpid(c,0,0); qsort(lat,n,8,cmpu);
    printf("xe_c2c mode=wake wait=%s a=%d b=%d n=%ld p50_ns=%lu p90_ns=%lu p99_ns=%lu\n",argv[5],a,b,n,lat[n/2],lat[n*9/10],lat[n*99/100]); return 0;}
  return 2;
}
