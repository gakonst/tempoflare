#!/bin/sh
# The 100 GiB stage of docs/DISK_NODE.md (§9, step 7): bloat100gf imported,
# opened and loaded by Rust tempo and the disk3 node with the docs/REAL_STATE.md
# method, on a box with the disk space dev-georgios lacks (bloat100gf's dump is
# ~107 GB, Rust's datadir ~280 GB (est.) and its load copy as much again).
#
#   sh scripts/storage/stage100.sh prep           packages, the data disk at $SD,
#                                                 the binaries, the disk3 bundle
#   sh scripts/storage/stage100.sh data           the dataset ($DS, setup.sh)
#   sh scripts/storage/stage100.sh import IMPL... import and disk ($AXES)
#   sh scripts/storage/stage100.sh load IMPL...   the cold and warm load
#                                                 (WORKLOAD=cold: load.sh's
#                                                 cold-heavy one, done apart)
#   sh scripts/storage/stage100.sh startup IMPL... startup (and rss)
#   sh scripts/storage/stage100.sh all IMPL...    all five in turn
# startup comes after the load: a disk3 node that ran on the imported
# datadir leaves its state ahead of the block store the load's copy starts
# from ("disk state ahead of the block store", sx_validator fail 64).
# IMPL is reth or tempolang@disk3 (default: both, Rust first). Run it as root
# (sudo -E) from the root of a tempolang checkout, on Linux x86-64 with apt.
# Every step skips what is already there (a binary in $SD/bin, a mounted /data,
# the dump, an axis listed in $SD/results/$GROUP.done), so a rerun after a
# failure, or on a fresh box, redoes only what is missing.
#
# The box (docs/REAL_STATE.md, "100 GiB"): boxctl create_box with a plan whose
# NVMe holds >= 1 TB, attach_box, copy a tempolang checkout to it (a git
# bundle: the repository is private) and, to save the box's time, txgen's and
# tempo-xtask's release binaries into $SD/bin (setup.sh's convention: a binary
# already there is kept). Without them prep builds both with cargo, txgen from
# tempoxyz/txgen at TXGEN_REF and tempo-xtask from tempo's tag. A box lives at
# most 2 h and Rust's import alone may take most of that at 100 GiB, so run one
# IMPL per box, on two boxes of the same plan and region at once.
#
# Env: SD (/data/storage), DS (bloat100gf), SIZE_MIB (102400), BLOAT_BALANCE
#   (16777215), DATA_DEVS (the disks to put /data on, RAID0 when several;
#   default every whole NVMe disk with no partition, filesystem or mount;
#   "none": $SD stays on the root filesystem), CPUS (0-7), MEM_CAP (24G), COLD
#   (1), AXES ("import disk"), DURATION (90), TPS (50000), GROUP
#   (s100-<host>), BIN_FROM (a directory of tempo-reth, tempo-xtask,
#   txgen-tempo and bench built elsewhere, copied into $SD/bin), TEMPO_VERSION (1.19.0), NU_VERSION (0.117.0),
#   TXGEN_PATCH (a patch applied to txgen before prep builds it, such as
#   scripts/storage/txgen-fast-signers.patch: a pool's signers from one parent
#   key, so WORKLOAD=cold can sign from up to millions of senders; default
#   none; a txgen-tempo already in $SD/bin is kept), TXGEN_REF
#   (ca43732), PROFILE (1: during tempolang's cold phase, PROFILE_AT s (20)
#   after its RPC answers, sample the validator thread's state and wait
#   channel every 10 ms for PROFILE_S s (30), plus a perf cpu-clock and
#   sched_switch record of it: $SD/results/$GROUP.prof.*; PROFILE_PERF=0
#   skips perf, which halved disk2's rate; PROFILE_IV the state sampling
#   interval, default 0.01 s), ACCT (1: the load's
#   node runs under strace of its mmaps and scripts/storage/memacct.py
#   writes its resident memory per allocation and process every 5 s to
#   $SD/results/$GROUP.acct/; root only).
set -eu
cd "$(dirname "$0")/../.."
export SD=${SD:-/data/storage} DS=${DS:-bloat100gf}
export SIZE_MIB=${SIZE_MIB:-102400} BLOAT_BALANCE=${BLOAT_BALANCE:-16777215}
export CPUS=${CPUS:-0-7} MEM_CAP=${MEM_CAP-24G} COLD=${COLD:-1}
export TEMPO_VERSION=${TEMPO_VERSION:-1.19.0}
export TXGEN_TEMPO_BIN=${TXGEN_TEMPO_BIN:-$SD/bin/txgen-tempo} TXGEN_BENCH_BIN=${TXGEN_BENCH_BIN:-$SD/bin/bench}
export TL_FRONT_DISK3=${TL_FRONT_DISK3:-$SD/bundle/tl-disk3}
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:/usr/local/bin:$PATH"
GROUP=${GROUP:-s100-$(hostname -s)}
NU_VERSION=${NU_VERSION:-0.117.0}; TXGEN_REF=${TXGEN_REF:-ca43732}
SUDO=; [ "$(id -u)" = 0 ] || SUDO=sudo
log() { echo "stage100 $(date -u +%H:%M:%S): $*" >&2; }
die() { log "$*"; exit 1; }
step=${1:-}; [ $# -eq 0 ] || shift
impls=${*:-reth tempolang@disk3}

free_disks() { # whole NVMe disks with nothing on them
  for d in /dev/nvme*n1; do
    [ -b "$d" ] || continue
    [ "$(lsblk -no NAME "$d" | wc -l)" = 1 ] && [ -z "$(lsblk -no FSTYPE,MOUNTPOINT "$d" | tr -d ' \n')" ] && echo "$d"
  done
}

prep_disk() {
  if mountpoint -q /data || [ "${DATA_DEVS:-}" = none ]; then $SUDO mkdir -p "$SD"; return 0; fi
  devs=${DATA_DEVS:-$(free_disks | tr '\n' ' ')}
  [ -n "$devs" ] || { log "no free NVMe disk: $SD on the root filesystem"; $SUDO mkdir -p "$SD"; return 0; }
  set -- $devs
  if [ $# -gt 1 ]; then
    command -v mdadm > /dev/null || $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq mdadm > /dev/null
    $SUDO mdadm --create /dev/md/data --run --level=0 --raid-devices=$# "$@" > /dev/null 2>&1
    dev=/dev/md/data
  else dev=$1; fi
  log "formatting $dev ($*) as /data"
  $SUDO mkfs.ext4 -q -F -E lazy_itable_init=1,lazy_journal_init=1 "$dev"
  $SUDO mkdir -p /data; $SUDO mount -o noatime "$dev" /data
  $SUDO mkdir -p "$SD"
}

prep_pkgs() {
  need=
  for c in jq curl git cc python3 taskset perf strace; do command -v "$c" > /dev/null || need=1; done
  if [ -n "$need" ]; then
    $SUDO apt-get update -qq
    p="build-essential clang pkg-config libssl-dev jq curl git util-linux python3 time sysstat strace"
    $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $p "linux-tools-$(uname -r)" linux-tools-common > /dev/null 2>&1 ||
      $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $p > /dev/null
  fi
  # txgen's pipeline (tempo's bench-e2e.nu) needs nu >= 0.117.0 (lib.sh
  # SB_NU_MIN; 0.99 fails its source; the 0.117 failure once blamed on it
  # was helpers.nu's ulimit, which load.sh patches): NU_VERSION into
  # /usr/local/bin, first on PATH
  if [ "$(nu --version 2> /dev/null)" != "$NU_VERSION" ]; then
    t=$(mktemp -d); a=nu-$NU_VERSION-x86_64-unknown-linux-gnu
    curl -sfL "https://github.com/nushell/nushell/releases/download/$NU_VERSION/$a.tar.gz" | tar -xz -C "$t"
    $SUDO cp "$t/$a/nu" /usr/local/bin/nu; rm -rf "$t"
  fi
  command -v uv > /dev/null ||
    curl -LsSf https://astral.sh/uv/install.sh | $SUDO env UV_INSTALL_DIR=/usr/local/bin INSTALLER_NO_MODIFY_PATH=1 sh > /dev/null
}

cargo_up() {
  command -v cargo > /dev/null && return 0
  curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal > /dev/null
  . "$HOME/.cargo/env"
}

prep_bins() {
  mkdir -p "$SD/bin" "$SD/src" "$SD/logs" "$SD/results"
  # binaries built elsewhere (BIN_FROM), each kept unless one is there
  if [ -n "${BIN_FROM:-}" ]; then
    for b in "$BIN_FROM"/*; do [ -e "$SD/bin/${b##*/}" ] || cp "$b" "$SD/bin/"; done
  fi
  if [ ! -x "$SD/bin/tempo-reth" ]; then
    a=tempo-v$TEMPO_VERSION-x86_64-unknown-linux-gnu
    curl -sfL "https://github.com/tempoxyz/tempo/releases/download/tempo%2Fv$TEMPO_VERSION/$a.tar.gz" | tar -xz -C "$SD/bin"
    mv "$SD/bin/$a" "$SD/bin/tempo-reth"
  fi
  # tempo's source: bench-e2e.nu for the load, and tempo-xtask
  [ -d "$SD/src/tempo" ] || git clone -q --depth 1 --branch "tempo/v$TEMPO_VERSION" https://github.com/tempoxyz/tempo "$SD/src/tempo"
  if [ ! -x "$SD/bin/tempo-xtask" ]; then
    cargo_up; log "building tempo-xtask v$TEMPO_VERSION"
    (cd "$SD/src/tempo" && CARGO_TARGET_DIR=$SD/target cargo build --locked -q -p tempo-xtask --release)
    cp "$SD/target/release/tempo-xtask" "$SD/bin/"
  fi
  if [ ! -x "$TXGEN_TEMPO_BIN" ] || [ ! -x "$TXGEN_BENCH_BIN" ]; then
    cargo_up; log "building txgen $TXGEN_REF"
    [ -d "$SD/src/txgen" ] || git clone -q https://github.com/tempoxyz/txgen "$SD/src/txgen"
    tp=; [ -z "${TXGEN_PATCH:-}" ] || tp=$(cd "$(dirname "$TXGEN_PATCH")" && pwd -P)/$(basename "$TXGEN_PATCH")
    (cd "$SD/src/txgen" && git checkout -q -f "$TXGEN_REF" && { [ -z "$tp" ] || git apply "$tp"; } &&
      CARGO_TARGET_DIR=$SD/target-txgen cargo build --locked -q --release -p txgen-tempo -p bench-cli)
    cp "$SD/target-txgen/release/txgen-tempo" "$SD/target-txgen/release/bench" "$SD/bin/"
  fi
  if [ ! -x "$TL_FRONT_DISK3" ]; then
    log "packing the disk3 bundle at $(git rev-parse --short=12 HEAD)"
    mkdir -p "$(dirname "$TL_FRONT_DISK3")"
    STATE_FILES=disk3 sh scripts/harness/pack.sh "$TL_FRONT_DISK3" > "$SD/logs/pack-disk3.log" 2>&1 ||
      { tail -n 5 "$SD/logs/pack-disk3.log" >&2; die "pack failed"; }
  fi
  for b in tempo-reth tempo-xtask txgen-tempo bench; do log "$b: sha256 $(sha256sum "$SD/bin/$b" | cut -c1-16)"; done
  log "tempo-reth: $("$SD/bin/tempo-reth" --version 2> /dev/null | head -n 1)"
  log "disk3 bundle: $("$TL_FRONT_DISK3" --version 2> /dev/null | head -n 1)"
}

host_line() {
  log "host $(hostname) kernel $(uname -r) cpus $(nproc): $(lscpu | sed -n 's/^Model name: *//p' | head -n 1)"
  log "mem $(free -g | awk '/^Mem:/ { print $2 }') GiB; $SD: $(df -h "$SD" 2> /dev/null | tail -n 1)"
  log "load $(cut -d' ' -f1-3 /proc/loadavg)"
}

data() {
  if [ ! -f "$SD/$DS/counts" ]; then
    t0=$(date +%s)
    sh scripts/storage/setup.sh "$DS"
    log "$DS generated in $(( $(date +%s) - t0 )) s"
  fi
  cat "$SD/$DS/counts" >&2
}

# one run.sh call (an axis list for one impl), skipped once done
axis() { # axes impl [env...]
  ax=$1; im=$2; shift 2; tag=$(echo "$ax" | tr ' ' '+')
  case " $* " in *" WORKLOAD=cold "*) tag=$tag-coldload ;; esac
  done_f=$SD/results/$GROUP.done; o=$SD/results/$GROUP.$tag.$im.out
  grep -qxF "$tag $im" "$done_f" 2> /dev/null && { log "$tag $im: done before"; return 0; }
  log "$tag $im: start, load $(cut -d' ' -f1-3 /proc/loadavg)"
  env "$@" GROUP="$GROUP" sh scripts/storage/run.sh "$DS" "$ax" "$im" > "$o" 2>&1 || { tail -n 20 "$o" >&2; die "$tag $im failed"; }
  ! grep -q '^storage: .* failed\|^storage: .* not ready\|"metric":"ok","value":0' "$o" || { tail -n 20 "$o" >&2; die "$tag $im: an axis failed"; }
  echo "$tag $im" >> "$done_f"
  log "$tag $im: done"
}

# where the validator thread spends the cold phase (tempolang only)
profile() { # impl
  [ "${PROFILE:-1}" = 1 ] && [ "${1%%@*}" = tempolang ] || return 0
  ( at=${PROFILE_AT:-20}; s=${PROFILE_S:-30}; out=$SD/results/$GROUP.prof
    end=$(( $(date +%s) + 3600 ))
    until curl -s -m 2 -X POST -H 'content-type: application/json' \
        --data '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' http://127.0.0.1:18545 2> /dev/null | grep -q result; do
      [ "$(date +%s)" -lt $end ] || exit 0; sleep 1
    done
    sleep "$at"
    pid=$(pgrep -o -f sx_validator_full || :); [ -n "$pid" ] || exit 0
    log "profile: validator thread $pid for $s s"
    # PROFILE_PERF=0: no perf (attaching perf -g halved disk2's rate on
    # bloat10gf, so the thread then mostly waits for work); the /proc
    # samples below cost nothing measurable
    if [ "${PROFILE_PERF:-1}" = 1 ] && command -v perf > /dev/null; then
      perf record -q -e cpu-clock -F 999 -g -t "$pid" -o "$out.cpu.data" -- sleep "$s" > /dev/null 2>&1 &
      perf record -q -e sched:sched_switch -g -t "$pid" -o "$out.sw.data" -- sleep "$s" > /dev/null 2>&1 &
    fi
    # the thread's faults, block-I/O delay (delayacct ticks) and run / runqueue
    # times at the start and end of the window
    awk '{ print "stat0 minflt", $10, "majflt", $12, "blkio_ticks", $42 }' "/proc/$pid/task/$pid/stat" > "$out.counters" 2> /dev/null || :
    echo "schedstat0 $(cat /proc/$pid/task/$pid/schedstat 2> /dev/null)" >> "$out.counters"
    # the thread's state (R running, S sleeping, D waiting on I/O) and wait channel
    t=$(( $(date +%s) + s ))
    while [ "$(date +%s)" -lt $t ] && [ -r "/proc/$pid/task/$pid/stat" ]; do
      echo "$(cut -d' ' -f3 "/proc/$pid/task/$pid/stat" 2> /dev/null) $(cat "/proc/$pid/task/$pid/wchan" 2> /dev/null)"
      sleep "${PROFILE_IV:-0.01}"
    done > "$out.states"
    awk '{ print "stat1 minflt", $10, "majflt", $12, "blkio_ticks", $42 }' "/proc/$pid/task/$pid/stat" >> "$out.counters" 2> /dev/null || :
    echo "schedstat1 $(cat /proc/$pid/task/$pid/schedstat 2> /dev/null)" >> "$out.counters"
    wait
    awk '{ n++; s[$1]++; if ($1 != "R") w[$1 " " $2]++ }
      END { for (k in s) printf "state %s %d %.1f%%\n", k, s[k], 100 * s[k] / n
            for (k in w) printf "wait %s %d %.1f%%\n", k, w[k], 100 * w[k] / n }' "$out.states" | sort -k3 -nr > "$out.summary"
    # text copies that outlive the box: the on-CPU samples by address (map
    # them with the validator's tlc build0 syms) and the switch-out stacks
    [ ! -f "$out.cpu.data" ] || perf script -i "$out.cpu.data" -F ip 2> /dev/null | sort | uniq -c | sort -nr > "$out.cpu.ips"
    [ ! -f "$out.sw.data" ] || perf script -i "$out.sw.data" -F ip,sym 2> /dev/null > "$out.sw.txt"
    cp "/proc/$pid/exe" "$out.elf" 2> /dev/null || :
    if [ -f "$out.sw.data" ]; then
      # switches out of the thread, by the first kernel path in the stack that blocks
      perf script -i "$out.sw.data" -F ip,sym 2> /dev/null | awk '
        /^$/ { if (k != "") c[k]++; k = ""; next }
        k == "" && $2 ~ /(pread|read_iter|filemap_fault|do_fault|handle_mm_fault|fdatasync|fsync|futex|poll|nanosleep|epoll|io_uring|wait4|pipe_read|pipe_write)/ { k = $2 }
        END { for (x in c) print "switch", x, c[x] }' | sort -k3 -nr | head -n 20 >> "$out.summary"
    fi
    log "profile: $out.summary"
  ) &
}

# ACCT=1: the disk3 node under strace (mmap, munmap, mremap) and memacct.py
acct() {
  w=$SD/bundle/tl-acct; d=$SD/results/$GROUP.strace; rm -rf "$d"; mkdir -p "$d"
  printf '#!/bin/sh\nif [ "${1:-}" = node ]; then exec strace -f -qq --seccomp-bpf -e trace=mmap,munmap,mremap -o %s/node.$$ %s "$@"; fi\nexec %s "$@"\n' "$d" "$TL_FRONT_DISK3" "$TL_FRONT_DISK3" > "$w"
  chmod +x "$w"; export TL_FRONT_DISK3=$w
  python3 -I scripts/storage/memacct.py "$d" "$SD/results/$GROUP.acct" 5 > "$SD/results/$GROUP.acct.log" 2>&1 &
}

case $step in
prep) host_line; prep_pkgs; prep_disk; prep_bins; host_line ;;
data) host_line; data ;;
import) for i in $impls; do axis "${AXES:-import disk}" "$i"; done ;;
startup) for i in $impls; do axis startup "$i"; done ;;
load) [ "${ACCT:-0}" != 1 ] || acct
  for i in $impls; do profile "$i"; axis load "$i" DURATION="${DURATION:-90}" TPS="${TPS:-50000}" READY_TIMEOUT="${READY_TIMEOUT:-3600}" WORKLOAD="${WORKLOAD:-hot}"; done ;;
all)
  host_line; prep_pkgs; prep_disk; prep_bins; data
  for i in $impls; do axis "${AXES:-import disk}" "$i"; done
  for i in $impls; do profile "$i"; axis load "$i" DURATION="${DURATION:-90}" TPS="${TPS:-50000}" READY_TIMEOUT="${READY_TIMEOUT:-3600}"; done
  for i in $impls; do axis startup "$i"; done
  host_line ;;
*) die "usage: scripts/storage/stage100.sh prep|data|import|load|startup|all [reth|tempolang@disk3 ...]" ;;
esac
