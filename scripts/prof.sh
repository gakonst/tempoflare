#!/bin/sh
# Self and inclusive profile of a tl0 program by function, from perf samples
# and the program's symbol file (tlc build0 syms; tests/crypto/tlc.sh writes
# OUT.syms next to OUT with TL_SYMS=1), with generated code (keccak, sha256,
# BLS12-381, bn254, secp256k1) named by the perf map the program writes with
# TL_PERFMAP=1 (crypto/jit_map.tl: /tmp/perf-<pid>.map).
#   scripts/prof.sh record <bin> <perf.data> [args...] < input
#       samples on cpu-clock with frame-pointer stacks (tl0c keeps rbp
#       frames), TL_PERFMAP=1 unless set
#   scripts/prof.sh attach <pid> <perf.data> <seconds>
#       the same on a running process (start it with TL_PERFMAP=1)
#   scripts/prof.sh report <bin.syms> <perf.data> [n]
#       the top n functions (default 40) by self time, then by inclusive
#       time, then the generated code's share by perf map name; samples in
#       generated code without a map line read [jit], the kernel's [kernel]
# PERF picks the perf binary (default perf), PROF_HZ the rate (default
# 4000), JITMAP a perf map to read instead of /tmp/perf-<pid>.map.
set -eu
PERF=${PERF:-perf}
case ${1:-} in
record)
  bin=$2; data=$3; shift 3
  TL_PERFMAP=${TL_PERFMAP:-1} exec "$PERF" record -q -e cpu-clock -F "${PROF_HZ:-4000}" -g -o "$data" -- "$bin" "$@" ;;
attach)
  exec "$PERF" record -q -e cpu-clock -F "${PROF_HZ:-4000}" -g -o "$3" -p "$2" -- sleep "$4" ;;
report)
  syms=$2; data=$3; n=${4:-40}
  # perf script: a header line per sample (its pid), one line per frame
  # (tab first, leaf first), a blank line
  "$PERF" script -i "$data" -F pid,ip 2>/dev/null | awk -v syms="$syms" -v n="$n" -v jitmap="${JITMAP:-}" '
    function hex(s,   i, c, v) {
      v = 0; s = tolower(s); sub(/^0x/, "", s)
      for (i = 1; i <= length(s); i++) {
        c = index("0123456789abcdef", substr(s, i, 1)) - 1
        if (c < 0) break
        v = v * 16 + c
      }
      return v
    }
    function fn_of(a,   lo, hi, mid) {
      if (a < A[1]) return "?"
      lo = 1; hi = NS
      while (lo < hi) { mid = int((lo + hi + 1) / 2); if (A[mid] <= a) lo = mid; else hi = mid - 1 }
      return N[lo]
    }
    # the perf map of pid p, once: sorted starts JA, ends JE, names JN
    function load_map(p,   f, l, x, i, j, t) {
      if (p in loaded) return
      loaded[p] = 1
      f = jitmap != "" ? jitmap : "/tmp/perf-" p ".map"
      while ((getline l < f) > 0) {
        split(l, x, " ")
        NJ++; JA[NJ] = hex(x[1]); JE[NJ] = JA[NJ] + hex(x[2]); JN[NJ] = x[3]
      }
      close(f)
      for (i = 2; i <= NJ; i++) for (j = i; j > 1 && JA[j - 1] > JA[j]; j--) {
        t = JA[j]; JA[j] = JA[j - 1]; JA[j - 1] = t
        t = JE[j]; JE[j] = JE[j - 1]; JE[j - 1] = t
        t = JN[j]; JN[j] = JN[j - 1]; JN[j - 1] = t
      }
    }
    function jit_of(a,   lo, hi, mid) {
      if (NJ == 0 || a < JA[1]) return "[jit]"
      lo = 1; hi = NJ
      while (lo < hi) { mid = int((lo + hi + 1) / 2); if (JA[mid] <= a) lo = mid; else hi = mid - 1 }
      return a < JE[lo] ? JN[lo] : "[jit]"
    }
    function flush_sample(   i) {
      if (d == 0) return
      tot++; self[S[1]]++
      if (S[1] in isjit) jself[S[1]]++
      split("", seen)
      for (i = 1; i <= d; i++) if (!(S[i] in seen)) { seen[S[i]] = 1; incl[S[i]]++ }
      d = 0
    }
    BEGIN { while ((getline l < syms) > 0) { if (l ~ /^budget /) continue; split(l, f, " "); NS++; A[NS] = hex(f[1]); N[NS] = f[2] } }
    /^[ \t]*$/ { flush_sample(); next }
    /^[^\t]/ { load_map($1); next }
    $1 ~ /^[0-9a-f]+$/ {
      a = hex($1); d++
      if (a >= 4194304 && a < 268435456) S[d] = fn_of(a)
      else if (a >= 9223372036854775808) S[d] = "[kernel]"
      else { S[d] = jit_of(a); isjit[S[d]] = 1 }
    }
    END {
      flush_sample()
      printf "samples %d\n%7s %7s  %s\n", tot, "self%", "incl%", "function"
      cmd = "sort -rn | head -n " n
      for (k in self) printf "%7.2f %7.2f  %s\n", 100 * self[k] / tot, 100 * incl[k] / tot, k | cmd
      close(cmd)
      print "-- inclusive"
      for (k in incl) printf "%7.2f  %s\n", 100 * incl[k] / tot, k | cmd
      close(cmd)
      js = 0; for (k in jself) js += jself[k]
      printf "-- generated code (perf map): %.2f%% of samples\n", tot ? 100 * js / tot : 0
      for (k in jself) printf "%7.2f  %s\n", 100 * jself[k] / tot, k | cmd
      close(cmd)
    }' ;;
*) echo "usage: scripts/prof.sh record <bin> <perf.data> [args...] | attach <pid> <perf.data> <seconds> | report <bin.syms> <perf.data> [n]" >&2; exit 2 ;;
esac
