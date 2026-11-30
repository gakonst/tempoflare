#!/usr/bin/perl
# tests/conc/inst.pl FID FILE: FILE with its shared-memory operations turned
# into the model checker's hooks (src-tl/tests/mc.tl), each given its line
# FID * 100000 + LINE, on the same line (so the lines stay the file's own).
# load64/store64/load8/store8 -> mc_ld64/mc_st64/mc_ld8/mc_st8(LINE, ...);
# xo_fence()/xo_sfence() -> mc_fence(LINE); xo_wait/xo_wake/xo_ntcpy ->
# mc_wait/mc_wake/mc_cpy(LINE, ...); xo_pause() -> mc_pause(LINE); raw
# futex syscalls syscall6(202, a, op, ...) -> mc_futex(LINE, a, op, ...);
# sched_yield and nanosleep (syscall6(24, ...), syscall6(35, ...)) ->
# mc_yield(LINE); xo_tsc() and xo_now() -> mc_tsc(LINE), a clock that
# jumps, so spin budgets run out. A statement that calls a futex wrapper
# (r3s_wait, r3s_wake, imp_px_futex, bs_futex, bs_fx) gets mc_cov(LINE); in
# front of it, so the line counts as reached (tests/conc/covered.txt).
# Instruction budgets (@insns) go: the hooks are not the code they model,
# and so do @deterministic marks (the hooks are mc's futex and fork calls).
use strict;
use warnings;
my ($fid, $file) = @ARGV;
open(my $in, '<', $file) or die "inst.pl: $file: $!";
my $n = 0;
my $prev = ';';
while (my $l = <$in>) {
    $n++;
    my $id = $fid * 100000 + $n;
    if ($l !~ m{^\s*//}) {
        # determinism roots would reach mc's own futex and fork calls
        # through the hooks: a protocol file under mc is not one
        $l =~ s/^\@deterministic;[ \t]*$//;
        $l =~ s/\@deterministic[ \t]+(?=(?:\@\S.*?\s)?fn\s)//g;
        $l =~ s/\@insns\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)[ \t]*//g;
        $l =~ s/\bload64\(/mc_ld64($id, /g;
        $l =~ s/\bstore64\(/mc_st64($id, /g;
        $l =~ s/\bload8\(/mc_ld8($id, /g;
        $l =~ s/\bstore8\(/mc_st8($id, /g;
        $l =~ s/\bxo_s?fence\(\)/mc_fence($id)/g;
        $l =~ s/\bxo_pause\(\)/mc_pause($id)/g;
        $l =~ s/\bxo_wait\(/mc_wait($id, /g;
        $l =~ s/\bxo_wake\(/mc_wake($id, /g;
        $l =~ s/\bxo_ntcpy\(/mc_cpy($id, /g;
        $l =~ s/\bsyscall6\(202,/mc_futex($id,/g;
        $l =~ s/\bsyscall6\((?:24|35),[^;]*\)/mc_yield($id)/g;
        $l =~ s/\bxo_tsc\(\)/mc_tsc($id)/g;
        $l =~ s/\bxo_now\(\)/mc_tsc($id)/g;
        my $code = $l; $code =~ s{//.*}{};
        if ($code =~ /(?<![a-z_0-9])(?:r3s_wait|r3s_wake|imp_px_futex|bs_futex|bs_fx)\(/ && $code !~ /\bfn\s/ && $prev =~ /[;{}]\s*$/) {
            $l =~ s/^(\s*)/$1mc_cov($id); /;
        }
    }
    my $c = $l; $c =~ s{//.*}{}; $c =~ s/\s+$//;
    $prev = $c if $c ne '';
    print $l;
}
