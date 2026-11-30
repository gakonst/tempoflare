#!/bin/sh
# src-tl/net against real commonware 2026.10.0 peers (net-shim, a test-only
# Rust package outside tlc's dependency-free build):
#   1. net-shim vectors == tests/net/stream_vectors.txt (the committed golden
#      file net_stream reads), then the net_stream tl test;
#   2. TCP, for SAKE V0/V1 x CUPS V0/V1: tl dialer -> commonware listener and
#      commonware dialer -> tl listener (handshake + 6 echoed records each),
#      and a wrong listener key rejected;
#   3. a commonware-p2p authenticated::lookup network configured as Tempo
#      configures it (SAKE V0, CUPS V0, namespace union_unique(TEMPO, _P2P),
#      channels 0..5) tracking the tl observer's key: the tl observer dials it
#      and receives every vote and certificate of the commonware consensus
#      fixture on channels 0/1 (epoch-muxed), each decoded by
#      consensus/codec.tl.
# usage: tests/net/interop.sh   (TL0C: the compiler, default seed/tlc)
#
# net-shim is not in the tree (no Rust in tlc's build, no cargo in CI): a
# net-shim/ directory is used when present, else the script takes it from
# the commit that last held it (git archive $SHIM_REV net-shim). It needs
# cargo and the network to fetch commonware 2026.10.0 from crates.io.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
SHIM_REV=27cd9f8b
if ! command -v cargo >/dev/null 2>&1; then
  echo "interop: skipped (no cargo; net-shim is a test-only Rust reference)"
  exit 0
fi
out=$(mktemp -d)
pids=""
cleanup() { for p in $pids; do kill "$p" 2>/dev/null || true; done; rm -rf "$out"; }
trap cleanup EXIT
shimdir=$root/net-shim
if [ ! -d "$shimdir" ]; then
  if ! git -C "$root" archive "$SHIM_REV" net-shim 2>/dev/null | tar -x -C "$out"; then
    echo "interop: skipped (no net-shim/ and no commit $SHIM_REV in this clone to take it from)"
    exit 0
  fi
  shimdir=$out/net-shim
fi
# tlc build0 FILES -o OUT, with the seed (scripts/build0.sh)
tlc() { shift; o=; f=; while [ $# -gt 0 ]; do if [ "$1" = -o ]; then o=$2; shift 2; else f="$f $1"; shift; fi; done; sh "$root/scripts/build0.sh" -o "$o" $f; }
(cd "$shimdir" && cargo build --release -q)
shim=${CARGO_TARGET_DIR:-$shimdir/target}/release/net-shim
fail=0

"$shim" vectors > "$out/vectors.txt"
if cmp -s "$out/vectors.txt" "$root/tests/net/stream_vectors.txt"; then
  echo "vectors: commonware output == tests/net/stream_vectors.txt"
else
  echo "vectors: FAIL (commonware output differs from the committed file)"; fail=1
fi

cd "$root/src-tl"
tlc build0 $(cat tests/net_stream.files) -o "$out/net_stream" >/dev/null
(cd "$root" && "$out/net_stream") || fail=1

C="rt.tl lib/mem.tl lib/layout.tl sys.tl crypto/blake3.tl crypto/transcript.tl crypto/sha512.tl crypto/ed25519.tl crypto/x25519.tl crypto/chacha20poly1305.tl net/stream.tl net/sock.tl net/conn.tl net/args.tl"
tlc build0 $C drivers/net_echo.tl -o "$out/net_echo" >/dev/null
tlc build0 $C world/os.tl net/p2p.tl consensus/vote.tl consensus/codec.tl drivers/net_observe.tl -o "$out/net_observe" >/dev/null

TL_SK=$(printf '7a%.0s' $(seq 32))
RS_SK=$(printf '3c%.0s' $(seq 32))
TL_PK=$("$out/net_echo" pk "$TL_SK")
RS_PK=$("$shim" pk "$RS_SK")
NS=6e65742d696e7465726f70   # "net-interop"
port=$((20000 + $$ % 20000))

for v in "0 0" "0 1" "1 0" "1 1"; do
  set -- $v
  port=$((port + 1))
  "$shim" listen $port $1 $2 "$RS_SK" "$TL_PK" $NS > "$out/shim.log" 2>&1 &
  sp=$!; pids="$pids $sp"
  if "$out/net_echo" dial 127.0.0.1 $port $1 $2 "$TL_SK" "$RS_PK" $NS 2> "$out/tl.log" && wait $sp; then
    echo "tcp sake V$1 cups V$2: tl dialer -> commonware listener ok ($(grep -c '^recv' "$out/shim.log") records received)"
  else
    echo "tcp sake V$1 cups V$2: tl dialer -> commonware listener FAIL"; cat "$out/tl.log" "$out/shim.log"; fail=1
  fi
  port=$((port + 1))
  "$out/net_echo" listen 127.0.0.1 $port $1 $2 "$TL_SK" "$RS_PK" $NS > "$out/tl.out" 2> "$out/tl.log" &
  tp=$!; pids="$pids $tp"
  sleep 0.3
  if "$shim" dial $port $1 $2 "$RS_SK" "$TL_PK" $NS > "$out/shim.log" 2>&1 && wait $tp; then
    echo "tcp sake V$1 cups V$2: commonware dialer -> tl listener ok ($(grep -c '^echo' "$out/shim.log") echoes)"
  else
    echo "tcp sake V$1 cups V$2: commonware dialer -> tl listener FAIL"; cat "$out/tl.log" "$out/shim.log"; fail=1
  fi
done

port=$((port + 1))
"$shim" listen $port 0 0 "$RS_SK" "$TL_PK" $NS > "$out/shim.log" 2>&1 &
sp=$!; pids="$pids $sp"
if "$out/net_echo" dial 127.0.0.1 $port 0 0 "$TL_SK" "$TL_PK" $NS 2> "$out/tl.log"; then
  echo "tcp wrong listener key: FAIL (accepted)"; fail=1
else
  echo "tcp wrong listener key: rejected ($(tr '\n' ' ' < "$out/tl.log"))"
fi
wait $sp 2>/dev/null || true

awk '$1=="M"{print 0, $2} $1=="K"{print 1, $2}' consensus/fixtures/cw_simplex_2026_10_0.txt > "$out/payloads.txt"
want=$(wc -l < "$out/payloads.txt")
port=$((port + 1))
"$out/net_observe" listen $((port + 1)) "$TL_SK" "$RS_PK" 60 $want - hello > "$out/capture.txt" 2> "$out/obs.log" &
op=$!; pids="$pids $op"
sleep 0.3
"$shim" p2p $port "$RS_SK" "$TL_PK" $((port + 1)) "$out/payloads.txt" > "$out/p2p.log" 2>&1 &
sp=$!; pids="$pids $sp"
if wait $op; then
  echo "p2p lookup (Tempo config): $(tail -1 "$out/obs.log" | sed 's/net_observe: //') of $want sent"
else
  echo "p2p lookup: FAIL"; cat "$out/obs.log"; tail -5 "$out/p2p.log"; fail=1
fi
wait $sp || { echo "p2p shim: FAIL"; tail -5 "$out/p2p.log"; fail=1; }
if [ $fail = 0 ]; then echo "interop: all ok"; else echo "interop: FAIL"; exit 1; fi
