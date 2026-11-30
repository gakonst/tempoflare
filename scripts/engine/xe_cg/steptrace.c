// steptrace ADDR SKIP STEPS CMD ARGS...: break at ADDR (absolute; ASLR off, PIE base 0x555555554000),
// on the SKIP-th hit start single-stepping STEPS instructions, printing each rip (hex) to stdout.
#define _GNU_SOURCE
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <sys/personality.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <fcntl.h>
int main(int argc, char **argv) {
    unsigned long addr = strtoul(argv[1], 0, 16); long skip = atol(argv[2]); long steps = atol(argv[3]);
    pid_t pid = fork();
    if (pid == 0) { personality(ADDR_NO_RANDOMIZE); ptrace(PTRACE_TRACEME, 0, 0, 0); int fd = open("/dev/null", 1); dup2(fd, 1); execvp(argv[4], argv + 4); _exit(127); }
    int st; waitpid(pid, &st, 0);
    long orig = ptrace(PTRACE_PEEKTEXT, pid, addr, 0);
    long hits = 0;
    for (;;) {
        ptrace(PTRACE_POKETEXT, pid, addr, (orig & ~0xffL) | 0xcc);
        ptrace(PTRACE_CONT, pid, 0, 0);
        waitpid(pid, &st, 0);
        if (!WIFSTOPPED(st)) { fprintf(stderr, "exited before hit\n"); return 1; }
        struct user_regs_struct r; ptrace(PTRACE_GETREGS, pid, 0, &r);
        ptrace(PTRACE_POKETEXT, pid, addr, orig);
        r.rip -= 1; ptrace(PTRACE_SETREGS, pid, 0, &r);
        if (++hits < skip) { ptrace(PTRACE_SINGLESTEP, pid, 0, 0); waitpid(pid, &st, 0); continue; }
        for (long i = 0; i < steps; i++) {
            ptrace(PTRACE_GETREGS, pid, 0, &r);
            printf("%llx\n", r.rip);
            ptrace(PTRACE_SINGLESTEP, pid, 0, 0); waitpid(pid, &st, 0);
            if (!WIFSTOPPED(st)) break;
        }
        kill(pid, SIGKILL); return 0;
    }
}
