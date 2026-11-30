# The storage scorecard's shared measurement code (sourced by scripts/storage/*.sh;
# docs/ARCHITECTURE.md, "Storage scorecard").
#
# Every axis script prints one JSON object per metric on stdout (and appends it
# to $SB_OUT when set), carrying the run line of scripts/run-id.sh, so a row of
# docs/scorecard.txt can cite the run it came from:
#   {"axis":"import","impl":"reth","dataset":"bloat1g","metric":"wall_s",
#    "value":81.2,"unit":"s","run":"<id>","commit":"<tempolang sha>",
#    "impl_version":"...","host":"...","cores":32,"cold":0,"mem_cap":0,"ts":"..."}
#
# sb_start/sb_run run a command in its own cgroup (cgroup v2, as root: a box)
# with an optional memory cap and no swap, and sample the RSS of its process
# tree every SB_TICK seconds (default 0.2). After sb_finish or sb_stop:
#   SB_STATUS     exit status; SB_OOM=1 when the cap's OOM killer fired
#   SB_WALL_MS    wall time
#   SB_CPU_MS     user+system CPU of the cgroup (empty without a cgroup)
#   SB_PEAK_RSS   peak of the sum of VmRSS over the process tree (bytes)
#   SB_CG_PEAK    the cgroup's memory.peak: RSS plus the page cache it charged
#   SB_WDEV       bytes written to the block device holding $SB_DIR
#                 (/proc/diskstats delta after sync): device-level writes, what
#                 write amplification is measured from (a dedicated box)
#   SB_WCG/SB_RCG bytes the cgroup wrote/read (io.stat, all devices)
#   SB_WPROC      bytes the process tree caused to be written to storage
#                 (/proc/<pid>/io write_bytes, the last sample of each
#                 process): works without root or a dedicated device
#   SB_CAP_FAIL   1 when MEM_CAP was asked for and could not be applied
# Environment: SB_OUT (results file), SB_DIR (the data directory measured),
#   SB_IMPL_VERSION, SB_RAM_MIB (the impl's own RAM pool or cache size in MiB,
#   recorded as ram_mib; null when the impl sizes itself), COLD (1: drop the
#   page cache first; every row records cache "cold", or "warm" = whatever
#   the page cache held, typically the dataset just read), MEM_CAP (bytes or a
#   size with a K/M/G suffix; empty: no cap), CPUS (a taskset -c list: the run
#   is pinned to those cores; empty: unpinned), SB_TICK.

SB_ROOT=${SB_ROOT:-$(cd "$(dirname "$0")/../.." && pwd -P)}
SB_TICK=${SB_TICK:-0.2}
SB_SUDO=
[ "$(id -u)" = 0 ] || SB_SUDO=sudo

sb_now_ms() { date +%s%3N; }

sb_bytes() { # 512M | 2G | 123 -> bytes
  case $1 in
  '') echo 0 ;;
  *[kK]) echo $(( ${1%?} * 1024 )) ;;
  *[mM]) echo $(( ${1%?} * 1048576 )) ;;
  *[gG]) echo $(( ${1%?} * 1073741824 )) ;;
  *) echo "$1" ;;
  esac
}

# the run line, once per invocation (exported to the scripts it runs):
# "run <id> commit <sha> host <h> cores <n> cpu <m> start <t>"
[ -n "${SB_RUNLINE:-}" ] || SB_RUNLINE=$(sh "$SB_ROOT/scripts/run-id.sh")
export SB_RUNLINE
sb_runline() { echo "$SB_RUNLINE"; }
sb_field() { sb_runline | awk -v k="$1" '{ for (i = 1; i < NF; i++) if ($i == k) { print $(i + 1); exit } }'; }

sb_emit() { # axis impl dataset metric value unit
  _v=$5; [ -n "$_v" ] || _v=null
  [ "${SB_CAP_FAIL:-0}" = 0 ] || MEM_CAP=
  _l=$(printf '{"axis":"%s","impl":"%s","dataset":"%s","metric":"%s","value":%s,"unit":"%s","run":"%s","commit":"%s","impl_version":"%s","host":"%s","cores":%s,"cold":%s,"cache":"%s","ram_mib":%s,"mem_cap":%s,"ts":"%s"}' \
    "$1" "$2" "$3" "$4" "$_v" "$6" "$(sb_field run)" "$(sb_field commit)" "${SB_IMPL_VERSION:-}" \
    "$(sb_field host)" "$(sb_field cores)" "${COLD:-0}" "$( [ "${COLD:-0}" = 1 ] && echo cold || echo warm)" "${SB_RAM_MIB:-null}" "$(sb_bytes "${MEM_CAP:-}")" "$(date -u +%Y-%m-%dT%H:%M:%SZ)")
  echo "$_l"
  [ -z "${SB_OUT:-}" ] || echo "$_l" >> "$SB_OUT"
}

sb_div() { awk -v a="$1" -v b="$2" -v p="${3:-3}" 'BEGIN { if (a == "" || b == "" || b + 0 == 0) print ""; else printf "%.*f\n", p, a / b }'; }

# the block device (as /proc/diskstats names it) holding a path
sb_dev() {
  _mm=$(findmnt -no MAJ:MIN -T "$1" 2> /dev/null | head -n 1 | tr -d ' ')
  [ -n "$_mm" ] && [ -r "/sys/dev/block/$_mm/uevent" ] || return 0
  sed -n 's/^DEVNAME=//p' "/sys/dev/block/$_mm/uevent"
}
sb_wsect() { awk -v d="$1" '$3 == d { print $10; exit }' /proc/diskstats; }

sb_drop_caches() {
  sync
  echo 3 | $SB_SUDO tee /proc/sys/vm/drop_caches > /dev/null 2>&1 ||
    { echo "storage: cannot drop the page cache (need root): COLD=1 is not cold" >&2; return 1; }
}

# the RSS (bytes) summed over a process and its descendants; with a second
# argument, also writes "<pid> <write_bytes>" of each of them to that file
sb_tree_rss() {
  awk -v root="$1" -v wf="${2:-}" '
    FILENAME != fn { fn = FILENAME; pid = fn; sub("/proc/", "", pid); sub("/status", "", pid) }
    /^PPid:/ { pp[pid] = $2 }
    /^VmRSS:/ { rss[pid] = $2 }
    END { inside[root] = 1
      for (changed = 1; changed; ) { changed = 0
        for (p in pp) if (!(p in inside) && (pp[p] in inside)) { inside[p] = 1; changed = 1 } }
      for (p in inside) { s += rss[p]
        if (wf != "") { w = 0; c = 0
          f = "/proc/" p "/io"; while ((getline l < f) > 0) if (l ~ /^write_bytes:/) { split(l, a, " "); w = a[2] }; close(f)
          f = "/proc/" p "/stat"; if ((getline l < f) > 0) { sub(/^.*\) /, "", l); split(l, a, " "); c = a[12] + a[13] }; close(f)
          print p, w, c > wf } }
      print s * 1024 }' /proc/[0-9]*/status 2> /dev/null || : # a process that exits mid-read
}

# the pids of a process and its descendants
# (cat, not awk's own file list: awk stops at a process that exits mid-scan
# and printed nothing, so sb_stop killed nothing and waited on a live node)
sb_tree_pids() {
  cat /proc/[0-9]*/status 2> /dev/null | awk -v root="$1" '
    /^Pid:/ { pid = $2 }
    /^PPid:/ { pp[pid] = $2 }
    END { inside[root] = 1
      for (changed = 1; changed; ) { changed = 0
        for (p in pp) if (!(p in inside) && (pp[p] in inside)) { inside[p] = 1; changed = 1 } }
      for (p in inside) print p }' || :
}

# a cgroup for one command: SB_CG, or empty when cgroup v2 is not writable
# under SB_CG_ROOT (default the root cgroup, which needs root): a cgroup
# delegated to this user with memory and io works without root, such as
# /sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice
# when this shell runs below it (docs/REAL_STATE.md)
sb_cg_make() {
  SB_CG=; _cr=${SB_CG_ROOT:-/sys/fs/cgroup}
  [ -w "$_cr/cgroup.subtree_control" ] || return 0
  for c in memory io cpu; do echo "+$c" > "$_cr/cgroup.subtree_control" 2> /dev/null || :; done
  SB_CG=$_cr/storage-sb.$$.$(sb_now_ms)
  mkdir "$SB_CG" 2> /dev/null || { SB_CG=; return 0; }
  # a cgroup without the memory and io controllers (a container's) measures nothing
  [ -f "$SB_CG/memory.peak" ] && [ -f "$SB_CG/io.stat" ] || { rmdir "$SB_CG" 2> /dev/null || :; SB_CG=; }
  [ -n "$SB_CG" ] || { [ -z "${MEM_CAP:-}" ] || { echo "storage: no memory controller here (a container?): MEM_CAP not applied" >&2; SB_CAP_FAIL=1; }; return 0; }
  _cap=$(sb_bytes "${MEM_CAP:-}")
  if [ "$_cap" -gt 0 ]; then
    if ! { echo "$_cap" > "$SB_CG/memory.max"; } 2> /dev/null; then
      echo "storage: no memory controller here (a container?): MEM_CAP not applied" >&2
      rmdir "$SB_CG"; SB_CG=; SB_CAP_FAIL=1; return 0
    fi
    echo 0 > "$SB_CG/memory.swap.max" 2> /dev/null || :
  fi
}
sb_cg_io() { # rbytes|wbytes
  [ -n "$SB_CG" ] && [ -r "$SB_CG/io.stat" ] || { echo; return; }
  tr ' ' '\n' < "$SB_CG/io.stat" | awk -F= -v k="$1" '$1 == k { s += $2 } END { print s + 0 }'
}

# sb_start <log> cmd...: starts cmd in the background in a fresh cgroup; SB_PID
sb_start() {
  _log=$1; shift
  [ -z "${CPUS:-}" ] || set -- taskset -c "$CPUS" "$@" # matched cores: CPUS=0-7
  [ -z "${MEM_CAP:-}" ] || [ -w "${SB_CG_ROOT:-/sys/fs/cgroup}/cgroup.subtree_control" ] ||
    echo "storage: MEM_CAP needs root and cgroup v2: not capped" >&2
  [ "${COLD:-0}" != 1 ] || sb_drop_caches || :
  sb_cg_make
  SB_DEV=$(sb_dev "${SB_DIR:-.}")
  sync; SB_W0=$(sb_wsect "$SB_DEV")
  SB_T0=$(sb_now_ms)
  if [ -n "$SB_CG" ]; then
    sh -c 'echo $$ > "$0/cgroup.procs"; exec "$@"' "$SB_CG" "$@" > "$_log" 2>&1 &
  else
    "$@" > "$_log" 2>&1 &
  fi
  SB_PID=$!
  SB_PEAK_RSS=0
  [ -d "/proc/$SB_PID" ] || echo "storage: /proc has no $SB_PID (another pid namespace, a sandbox?): RSS and writes not sampled" >&2
  SB_WF=$(mktemp "${TMPDIR:-/tmp}/sb-w.XXXXXX"); : > "$SB_WF"
}
sb_sample() { # one RSS sample of SB_PID's tree (raises SB_PEAK_RSS); prints it
  _r=$(sb_tree_rss "$SB_PID" "$SB_WF.s" | tail -n 1); _r=${_r:-0}
  [ ! -s "$SB_WF.s" ] || { cat "$SB_WF.s" >> "$SB_WF"; : > "$SB_WF.s"; }
  [ "$_r" -le "$SB_PEAK_RSS" ] || SB_PEAK_RSS=$_r
  echo "$_r"
}
# sb_finish: waits for SB_PID, sampling, and collects the counters
sb_finish() {
  while kill -0 "$SB_PID" 2> /dev/null; do sb_sample > /dev/null; sleep "$SB_TICK"; done
  SB_STATUS=0; wait "$SB_PID" || SB_STATUS=$?
  sb_collect
}
# sb_stop: SIGINT, SIGKILL after 30 s (bench-e2e.nu's policy), then collects
sb_stop() {
  _tree=$(sb_tree_pids "$SB_PID")
  [ -z "$SB_CG" ] || _tree="$_tree $(cat "$SB_CG/cgroup.procs" 2> /dev/null)"
  for p in $_tree; do kill -INT "$p" 2> /dev/null || :; done
  _i=0; while [ $_i -lt 150 ]; do
    _alive=; for p in $_tree; do kill -0 "$p" 2> /dev/null && _alive=1; done
    [ -n "$_alive" ] || break; sleep 0.2; _i=$((_i + 1))
  done
  for p in $_tree; do kill -KILL "$p" 2> /dev/null || :; done
  SB_STATUS=0; wait "$SB_PID" 2> /dev/null || SB_STATUS=$?
  sb_collect
}
sb_collect() {
  SB_WALL_MS=$(( $(sb_now_ms) - SB_T0 ))
  sync; _w1=$(sb_wsect "$SB_DEV")
  SB_WDEV=; [ -z "$SB_W0" ] || [ -z "$_w1" ] || SB_WDEV=$(( (_w1 - SB_W0) * 512 ))
  SB_WPROC=$(awk '{ w[$1] = $2 } END { for (p in w) s += w[p]; print s + 0 }' "$SB_WF" 2> /dev/null)
  SB_CPU_PROC=$(awk -v hz="$(getconf CLK_TCK)" '{ c[$1] = $3 } END { for (p in c) s += c[p]; print int(s * 1000 / hz) }' "$SB_WF" 2> /dev/null)
  rm -f "$SB_WF" "$SB_WF.s"
  SB_CPU_MS= SB_CG_PEAK= SB_CG_MAX= SB_CG_HIGHEV= SB_CG_MAXEV= SB_CG_OOMEV= SB_WCG= SB_RCG= SB_OOM=0
  if [ -z "$SB_CG" ]; then
    SB_CPU_MS=$SB_CPU_PROC # sampled: misses up to SB_TICK of each process's end
  else
    SB_CPU_MS=$(awk '$1 == "usage_usec" { print int($2 / 1000) }' "$SB_CG/cpu.stat" 2> /dev/null || :)
    SB_CG_PEAK=$(cat "$SB_CG/memory.peak" 2> /dev/null || :)
    SB_WCG=$(sb_cg_io wbytes); SB_RCG=$(sb_cg_io rbytes)
    _k=$(awk '$1 == "oom_kill" { print $2 }' "$SB_CG/memory.events" 2> /dev/null || :)
    # the cap as the cgroup held it (memory.max, bytes: MEM_CAP) and its
    # memory.events: high (over memory.high, throttled; none is set here),
    # max (an allocation met memory.max and reclaimed to go on), oom (the
    # cap could not be met)
    SB_CG_MAX=$(cat "$SB_CG/memory.max" 2> /dev/null || :)
    SB_CG_HIGHEV=$(awk '$1 == "high" { print $2 }' "$SB_CG/memory.events" 2> /dev/null || :)
    SB_CG_MAXEV=$(awk '$1 == "max" { print $2 }' "$SB_CG/memory.events" 2> /dev/null || :)
    SB_CG_OOMEV=$(awk '$1 == "oom" { print $2 }' "$SB_CG/memory.events" 2> /dev/null || :)
    [ "${_k:-0}" = 0 ] || SB_OOM=1
    for p in $(cat "$SB_CG/cgroup.procs" 2> /dev/null); do kill -KILL "$p" 2> /dev/null || :; done
    sleep 0.2; rmdir "$SB_CG" 2> /dev/null || :
  fi
}
# sb_run <log> cmd...: sb_start, then sb_finish
sb_run() { sb_start "$@"; sb_finish; }

# the allocated bytes of a path (what it costs on disk) and its apparent bytes
sb_du() { du -s -B1 "$1" 2> /dev/null | awk '{ print $1 }'; }
sb_du_apparent() { du -s -B1 --apparent-size "$1" 2> /dev/null | awk '{ print $1 }'; }

# JSON-RPC: the head block number (decimal) of an endpoint, or empty
sb_head() {
  _h=$(curl -s -m 2 -X POST -H 'content-type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' "$1" 2> /dev/null |
    sed -n 's/.*"result":"\(0x[0-9a-fA-F]*\)".*/\1/p')
  [ -z "$_h" ] || printf '%d\n' "$_h"
}

# the median of the numbers on stdin
sb_median() { sort -n | awk '{ a[NR] = $1 } END { if (NR) print (NR % 2 ? a[(NR + 1) / 2] : int((a[NR / 2] + a[NR / 2 + 1]) / 2)) }'; }

# the impl's version: <bin> --version's first line, or tempolang's commit
sb_impl_version() { # impl bin
  case $1 in
  tempolang) echo "tempolang-$(sb_field commit)" ;;
  *) "$2" --version 2> /dev/null | head -n 1 | tr ' ' '_' ;;
  esac
}

# the dataset's counts (scripts/storage/setup.sh writes <dataset dir>/counts):
# ACCOUNTS SLOTS ENTRIES DUMP_BYTES BLOCK (SIGNABLE when setup.sh had one), as
# shell assignments
sb_counts() { ACCOUNTS= SLOTS= ENTRIES= DUMP_BYTES= BLOCK= SIGNABLE=; [ ! -f "$1/counts" ] || . "$1/counts"; }

sb_die() { echo "storage: $*" >&2; exit 2; }
# txgen's pipeline (scripts/storage/txgen.nu over tempo's bench-e2e.nu, run
# by load.sh and buildbench.sh) needs nu >= SB_NU_MIN (0.99 fails its
# "source bench-e2e.nu") and uv (tempo's contrib/bench/txgen/helpers.nu runs
# "uv run --with yq==3.4.3 yq"): setup.sh bin installs both into $SD/bin,
# which those scripts put first on PATH.
SB_NU_MIN=0.117.0
# sb_vge <a> <b>: dotted version a at least b
sb_vge() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -t. -k1,1n -k2,2n -k3,3n | head -n 1)" = "$2" ]; }
# sb_nu_ok: the nu on PATH is at least SB_NU_MIN
sb_nu_ok() { _sb_nv=$(nu --version 2> /dev/null | head -n 1); [ -n "$_sb_nv" ] && sb_vge "$_sb_nv" "$SB_NU_MIN"; }
