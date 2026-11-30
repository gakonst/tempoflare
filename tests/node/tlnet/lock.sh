# Sourced by tests/node/tlnet/run.sh and rpc.sh, whose validators listen on
# the localnet's fixed loopback ports (127.0.0.1:8200..8700, the addresses in
# genesis.json and the signed txs.txt, so they cannot move): tlnet_lock
# takes an exclusive flock on TLNET_LOCK (default $HOME/lanes/tlnet.lock,
# the lock shared hosts wrap tlnet runs in) on file descriptor 9, which the
# validators inherit, so a second run on the host waits until the first one
# and everything it started are gone instead of colliding on the ports. A
# run whose ancestor already holds that lock (a caller that wrapped it in
# flock(1) on the same file) goes on without waiting; TLNET_LOCK=- skips it.
tlnet_lock() {
  L=${TLNET_LOCK:-$HOME/lanes/tlnet.lock}
  [ "$L" = - ] && return 0
  command -v flock > /dev/null || { echo "tlnet: no flock(1), running unlocked" >&2; return 0; }
  mkdir -p "$(dirname "$L")"
  : >> "$L"
  if command -v lslocks > /dev/null; then
    f=$(readlink -f "$L")
    held=$(lslocks -n -r -o PID,PATH 2> /dev/null | awk -v f="$f" '$2 == f { print $1 }')
    p=$$
    while [ -n "$held" ] && [ -n "$p" ] && [ "$p" -gt 1 ]; do
      for h in $held; do [ "$h" = "$p" ] && return 0; done
      p=$(sed 's/.*) [A-Za-z] \([0-9]*\) .*/\1/' "/proc/$p/stat" 2> /dev/null || :)
    done
  fi
  exec 9>> "$L"
  if ! flock -n 9; then
    echo "tlnet: waiting for $L (another localnet run holds it)" >&2
    flock 9
  fi
}
